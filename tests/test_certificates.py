import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import certificates as certificates
from lab import issue_certificates


class CertificateFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.fixture.name)
        issue_certificates(cls.directory)
        cls.cert = (cls.directory / "gateway.pem").read_bytes()
        cls.key = (cls.directory / "gateway.key").read_bytes()
        cls.ca = (cls.directory / "ca.pem").read_bytes()
        cls.metadata = cls.validate()

    @classmethod
    def tearDownClass(cls):
        cls.fixture.cleanup()

    @classmethod
    def validate(cls, cert=None, key=None, **options):
        return certificates.validate_pair(cert or cls.cert, key or cls.key,
                                          **{"name": "pqtls.test", "ca": cls.ca,
                                             "min_valid_seconds": 0, **options})


class CertificateTests(CertificateFixture):
    def test_valid_pair_and_public_only_metadata(self):
        self.assertEqual(self.metadata["server_name"], "pqtls.test")
        self.assertEqual(len(self.metadata["certificate_sha256"]), 64)
        self.assertNotIn("key", self.metadata)
        self.assertNotIn(self.key[:40].decode(), json.dumps(self.metadata))

    def test_untrusted_hostname_mismatch_key_and_short_lifetime_rejected(self):
        for options in ({"ca": (self.directory / "wrong-ca.pem").read_bytes()},
                        {"name": "wrong.pqtls.test"},
                        {"key": (self.directory / "origin.key").read_bytes()},
                        {"min_valid_seconds": 3 * 86400}):
            with self.subTest(options=list(options)), self.assertRaises(ValueError):
                self.validate(**options)

    def test_extra_key_material_in_chain_or_key_is_rejected(self):
        for cert, key in ((self.cert + self.key, self.key), (self.cert, self.key + self.key)):
            with self.assertRaises(ValueError):
                self.validate(cert, key)

    def test_ca_cannot_be_used_as_server_leaf(self):
        with self.assertRaises(ValueError):
            self.validate(self.ca, (self.directory / "ca.key").read_bytes())

    def test_ca_bundle_never_accepts_private_key_material(self):
        with self.assertRaises(ValueError):
            self.validate(ca=self.ca + (self.directory / "ca.key").read_bytes())

    def test_fifo_input_does_not_block(self):
        with tempfile.TemporaryDirectory() as temp:
            fifo = Path(temp) / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                certificates.read_pem(fifo)

    def test_store_lock_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            store = certificates.Store(Path(temp) / "store", reader_gid=os.getegid())
            with store.locked(create=True):
                release = store.stage(self.cert, self.key, self.metadata)
                store.select(release)
                self.assertEqual(store.current(), release)
                self.assertEqual((store.path / release / "privkey.pem").stat().st_mode & 0o777, 0o440)
                with self.assertRaises(ValueError):
                    with store.locked():
                        pass
                for target in ("../../outside", "/etc", "releases/../outside"):
                    with self.assertRaises(ValueError):
                        store.select(target)
                key = store.path / release / "privkey.pem"
                key.unlink()
                key.symlink_to(self.directory / "gateway.key")
                with self.assertRaises(ValueError):
                    store.metadata(release)
            store.path.chmod(0o777)
            with self.assertRaises(ValueError):
                with store.locked():
                    pass

    def test_strict_operator_umask_still_grants_only_runtime_group_access(self):
        with tempfile.TemporaryDirectory() as temp:
            previous = os.umask(0o077)
            try:
                store = certificates.Store(Path(temp) / "store", reader_gid=os.getegid())
                with store.locked(create=True):
                    release = store.stage(self.cert, self.key, self.metadata)
                    for directory in (store.path, store.path / "releases", store.path / release):
                        self.assertEqual(directory.stat().st_mode & 0o777, 0o750)
                    self.assertEqual((store.path / release / "privkey.pem").stat().st_mode & 0o777, 0o440)
            finally:
                os.umask(previous)


class TransactionTests(CertificateFixture):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = certificates.Store(Path(self.temp.name) / "store", reader_gid=os.getegid())
        self.lock = self.store.locked(create=True)
        self.lock.__enter__()
        self.previous = self.store.stage(self.cert, self.key, self.metadata)
        self.store.select(self.previous)
        # A second valid leaf, signed by the wrong CA, suffices here to exercise
        # the already-validated transaction boundary; trust rejection is above.
        self.next_cert = (self.directory / "untrusted.pem").read_bytes()
        self.next_key = (self.directory / "untrusted.key").read_bytes()
        self.next_metadata = self.validate(self.next_cert, self.next_key,
                                          ca=(self.directory / "wrong-ca.pem").read_bytes())
        self.context = {"container_id": "test-identity"}
        self.adapter = FakeAdapter(self.store, self.previous)

    def tearDown(self):
        self.lock.__exit__(None, None, None)
        self.temp.cleanup()

    def rotate(self):
        return certificates.rotate(self.store, self.adapter, self.context,
                                   self.next_cert, self.next_key, self.next_metadata)

    def test_rotation_commits_only_after_health(self):
        result = self.rotate()
        self.assertTrue(result["passed"])
        self.assertTrue(result["key_changed"])
        self.assertNotEqual(self.store.current(), self.previous)
        self.assertIsNone(self.store.journal())
        self.assertTrue((self.store.path / self.previous / "privkey.pem").is_file())

    def test_reload_and_postcheck_failures_restore_previous_release(self):
        for fail in ("reload", "health"):
            with self.subTest(fail=fail):
                self.adapter.fail = fail
                with self.assertRaises(certificates.RotationError) as error:
                    self.rotate()
                self.assertTrue(error.exception.rollback_verified)
                self.assertEqual(self.store.current(), self.previous)
                self.assertIsNone(self.store.journal())

    def test_failed_rollback_retains_journal_and_blocks_rotation(self):
        self.adapter.fail = "all"
        with self.assertRaises(certificates.RotationError) as error:
            self.rotate()
        self.assertFalse(error.exception.rollback_verified)
        self.assertIsNotNone(self.store.journal())
        with self.assertRaises(ValueError):
            self.rotate()
        self.adapter.fail = None
        result = certificates.recover(self.store, self.adapter, self.context)
        self.assertTrue(result["recovered"])
        self.assertIsNone(self.store.journal())

    def test_interrupted_switch_recovers_and_rejects_different_context(self):
        candidate = self.store.stage(self.next_cert, self.next_key, self.next_metadata)
        self.store.journal({"previous": self.previous, "candidate": candidate, "context": self.context})
        self.store.select(candidate)
        with self.assertRaises(ValueError):
            certificates.recover(self.store, self.adapter, {"container_id": "different"})
        self.assertEqual(self.store.current(), candidate)
        certificates.recover(self.store, self.adapter, self.context)
        self.assertEqual(self.store.current(), self.previous)

    def test_legacy_reference_journal_can_be_recovered_after_adapter_upgrade(self):
        candidate = self.store.stage(self.next_cert, self.next_key, self.next_metadata)
        self.store.journal({"previous": self.previous, "candidate": candidate, "context": self.context})
        self.store.select(candidate)
        context = {**self.context, "runtime_adapter": "reference-nginx"}
        certificates.recover(self.store, self.adapter, context)
        self.assertEqual(self.store.current(), self.previous)

    def test_unhealthy_baseline_never_switches(self):
        with patch.object(self.adapter, "health", side_effect=RuntimeError("baseline failed")):
            with self.assertRaises(RuntimeError):
                self.rotate()
        self.assertEqual(self.store.current(), self.previous)
        self.assertIsNone(self.store.journal())

    def test_repeated_active_pair_is_healthy_noop_without_reload(self):
        self.adapter.fail = "all"
        result = certificates.rotate(self.store, self.adapter, self.context, self.cert, self.key, self.metadata)
        self.assertTrue(result["passed"])
        self.assertFalse(result["changed"])
        self.assertEqual(self.store.current(), self.previous)
        self.assertIsNone(self.store.journal())

    def test_modified_stored_private_key_is_detected(self):
        key = self.store.path / self.previous / "privkey.pem"
        key.chmod(0o640)
        key.write_bytes(self.next_key)
        with self.assertRaises(ValueError):
            self.store.metadata(self.previous)


class FakeAdapter:
    def __init__(self, store, previous):
        self.store, self.previous, self.fail = store, previous, None

    def health(self, fingerprint):
        return {"passed": True, "certificate_sha256": fingerprint}

    def reload(self):
        if self.fail == "all" or self.fail == "reload" and self.store.current() != self.previous:
            raise RuntimeError("Injected reload failure")

    def wait(self, fingerprint):
        if self.fail == "health" and self.store.current() != self.previous:
            raise RuntimeError("Injected post-reload health failure")
        return self.health(fingerprint)
