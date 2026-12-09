import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import credential_adapters as adapters
import certificates
from authority_fixture import create


class ImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temp.name)
        create(cls.directory)
        cls.adapter = adapters.REGISTRY.get("reference-openssl")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def read(self, name):
        return (self.directory / name).read_bytes()

    def test_der_leaf_encrypted_key_and_unordered_pkcs7_build_expected_chain(self):
        prepared = self.adapter.prepare(self.read("server.cer"), self.read("encrypted.key"),
                                       chain=[(self.read("issuers.p7b"), "auto")], password=b"disposable-import-test")
        self.assertEqual(prepared.fullchain, self.read("fullchain.pem"))
        self.assertEqual(len(prepared.certificates), 2)
        self.assertEqual(prepared.certificates[0]["family"], "rsa")
        metadata = certificates.validate_pair(prepared.fullchain, prepared.private_key,
                                               name="pqtls.test", ca=self.read("root.pem"), min_valid_seconds=0)
        self.assertEqual(metadata["chain_certificates"], 2)

    def test_pkcs12_mac_password_and_chain(self):
        prepared = self.adapter.prepare(self.read("server.pfx"), form="pkcs12", password=b"disposable-import-test")
        self.assertEqual(prepared.fullchain, self.read("fullchain.pem"))
        for password in (b"wrong-password", b""):
            with self.assertRaises(ValueError) as error:
                self.adapter.prepare(self.read("server.pfx"), form="pkcs12", password=password)
            self.assertNotIn(password.decode() if password else "secret-never-used", str(error.exception))

    def test_bundled_root_is_not_trusted_implicitly(self):
        prepared = self.adapter.prepare(self.read("server.pfx"), form="pkcs12", password=b"disposable-import-test")
        with self.assertRaises(ValueError):
            certificates.validate_pair(prepared.fullchain, prepared.private_key, name="pqtls.test", min_valid_seconds=0)

    def test_der_key_and_unrelated_issuer_rejection(self):
        prepared = self.adapter.prepare(self.read("fullchain.pem"), self.read("server.der.key"))
        self.assertEqual(prepared.fullchain, self.read("fullchain.pem"))
        with self.assertRaises(ValueError):
            self.adapter.prepare(self.read("server.pem"), self.read("server.key"), chain=[(self.read("root.pem"), "auto")])

    def test_extra_keys_or_private_key_in_certificate_bundle_rejected(self):
        for cert, key in ((self.read("server.pem") + self.read("server.key"), self.read("server.key")),
                          (self.read("server.pem"), self.read("server.key") * 2)):
            with self.assertRaises(ValueError):
                self.adapter.prepare(cert, key)

    def test_inspection_is_public_metadata_and_not_trust(self):
        info = adapters.inspect_certificate(self.read("server.pem"))
        self.assertEqual(info["family"], "rsa")
        self.assertNotIn("PRIVATE", json.dumps(info))
        for value in ("gost2012_256", "1.2.643.7.1.1.1.1", "gost2001"):
            self.assertEqual(adapters.algorithm_family(value), "gost")

    def test_prepared_object_repr_omits_private_key(self):
        prepared = self.adapter.prepare(self.read("fullchain.pem"), self.read("server.key"))
        self.assertNotIn("PRIVATE", repr(prepared))

    def test_pem_trust_bytes_are_preserved_for_existing_recovery_journals(self):
        original = b"\n" + self.read("root.pem").replace(b"\n", b"\r\n") + b"\n"
        self.assertEqual(adapters.trust_input(original), original)
        self.assertEqual(adapters.trust_input(self.read("root.cer")), self.read("root.pem"))

    def test_unsupported_algorithm_requires_adapter_before_key_decryption(self):
        with patch.object(adapters, "inspect_certificate", return_value={"family": "gost"}):
            with self.assertRaisesRegex(ValueError, "separate crypto/runtime adapter"):
                self.adapter.prepare(self.read("server.pem"), self.read("encrypted.key"), password=b"wrong")

    def test_password_uses_fd_and_private_password_file_permissions(self):
        secret = b"disposable-import-test"
        original = subprocess.run
        seen = []
        def capture(command, **kwargs):
            seen.append(command)
            return original(command, **kwargs)
        with patch.object(adapters.subprocess, "run", side_effect=capture):
            self.adapter.prepare(self.read("fullchain.pem"), self.read("encrypted.key"), password=secret)
        self.assertTrue(any("-passin" in c for c in seen))
        self.assertTrue(all(secret.decode() not in str(c) for c in seen))
        path = self.directory / "password.txt"
        self.assertEqual(adapters.read_input(path, secret=True), secret)
        path.chmod(0o644)
        try:
            with self.assertRaises(ValueError):
                adapters.read_input(path, secret=True)
        finally:
            path.chmod(0o600)

    def test_unknown_adapter_and_duplicate_registration_fail(self):
        registry = adapters.AdapterRegistry()
        registry.register(adapters.ReferenceOpenSSL())
        with self.assertRaises(ValueError):
            registry.register(adapters.ReferenceOpenSSL())
        with self.assertRaises(ValueError):
            registry.get("gost-cryptopro")

    def test_key_handle_never_falls_back_to_file_key_or_exports_hardware_material(self):
        reference = adapters.KeyReference.parse("pkcs11:object=server-key;type=private")
        self.assertEqual(reference.kind, "pkcs11")
        with patch.object(adapters, "crypto") as crypto:
            with self.assertRaisesRegex(ValueError, "provider-specific"):
                self.adapter.prepare(self.read("server.pem"), reference)
            crypto.assert_not_called()
        for locator in ("pkcs11:object=server;pin-value=1234", "os-store:alias?password=secret", "missing-scheme"):
            with self.assertRaises(ValueError):
                adapters.KeyReference.parse(locator)

    def test_pkcs12_without_mac_is_rejected(self):
        target = self.directory / "no-mac.pfx"
        subprocess.run(["openssl", "pkcs12", "-export", "-nomac", "-in", str(self.directory / "server.pem"),
                        "-inkey", str(self.directory / "server.key"), "-passout", "file:" + str(self.directory / "password.txt"),
                        "-out", str(target)], check=True, capture_output=True)
        with self.assertRaisesRegex(ValueError, "integrity MAC"):
            self.adapter.prepare(target.read_bytes(), form="pkcs12", password=b"disposable-import-test")

    def test_der_inputs_reject_trailing_data(self):
        with self.assertRaises(ValueError):
            adapters.decode_certificates(self.read("server.cer") + b"trailing")
        with self.assertRaises(ValueError):
            self.adapter.prepare(self.read("fullchain.pem"), self.read("server.der.key") * 2)

    def test_legacy_pfx_requires_explicit_opt_in(self):
        target = self.directory / "legacy.pfx"
        subprocess.run(["openssl", "pkcs12", "-export", "-legacy", "-in", str(self.directory / "server.pem"),
                        "-inkey", str(self.directory / "server.key"), "-certfile", str(self.directory / "issuers.pem"),
                        "-passout", "file:" + str(self.directory / "password.txt"), "-out", str(target)],
                       check=True, capture_output=True)
        with self.assertRaises(ValueError):
            self.adapter.prepare(target.read_bytes(), form="pkcs12", password=b"disposable-import-test")
        prepared = self.adapter.prepare(target.read_bytes(), form="pkcs12", password=b"disposable-import-test",
                                         legacy_pkcs12=True)
        self.assertEqual(prepared.fullchain, self.read("fullchain.pem"))


if __name__ == "__main__":
    unittest.main()
