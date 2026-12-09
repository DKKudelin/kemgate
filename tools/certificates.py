#!/usr/bin/env python3
"""Validate and rotate one reference Nginx container's frontend certificate pair.

Linux host tool. No certificate issuance, shell commands, or Docker socket in the
gateway. A dedicated directory is mounted read-only at /certs; configuration uses
/certs/current/{fullchain.pem,privkey.pem}. Only this tool may change the store.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls  # noqa: E402
import credential_adapters as credentials  # noqa: E402

RELEASE = re.compile(r"releases/[a-f0-9]{32}")
CERTIFICATE = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")
PRIVATE_KEY = re.compile(rb"-----BEGIN (?P<kind>(?:RSA |EC )?PRIVATE KEY)-----\s+"
                         rb"[A-Za-z0-9+/=\r\n]+-----END (?P=kind)-----")
MAX_PEM_BYTES = 1024 * 1024
SOURCE_FILES = ("tools/certificates.py", "tools/rotation_lab.py", "tests/test_certificates.py",
                "tools/loadclient/cmd/healthcheck/main.go",
                "tools/loadclient/cmd/healthcheck/main_test.go", "tools/loadclient/go.mod",
                ".go-version", "pqtls.py", "tools/lab.py", "Dockerfile", "sources.lock.json", "Makefile",
                "tools/credential_adapters.py", "tests/test_credentials.py", "tools/authority_fixture.py")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_pem(path):
    # ACME clients commonly expose symlinks. Snapshot the resolved file once;
    # store contents themselves never accept symlinks for certificate/key files.
    descriptor = os.open(Path(path).resolve(strict=True), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("PEM input must be a regular file")
        data = handle.read(MAX_PEM_BYTES + 1)
    if not data or len(data) > MAX_PEM_BYTES:
        raise ValueError("PEM input is empty or exceeds 1 MiB")
    return data


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *map(str, args)], input=data,
                            capture_output=True, timeout=15, check=False)
    if result.returncode:
        # Never include private-key command output or input in exceptions.
        raise ValueError("OpenSSL validation failed: " + str(args[0]))
    return result.stdout


def certificate_bundle(data, maximum):
    chain = CERTIFICATE.findall(data)
    if not chain or len(chain) > maximum or CERTIFICATE.sub(b"", data).strip():
        raise ValueError(f"Bundle must contain 1..{maximum} PEM certificates only, with no private keys")
    return chain


def validate_pair(cert, key, *, name, ca=None, min_valid_seconds=7 * 86400):
    metadata = validate_chain(cert, name=name, ca=ca, min_valid_seconds=min_valid_seconds)
    if not PRIVATE_KEY.fullmatch(key.strip()):
        raise ValueError("Supply exactly one unencrypted PEM private key")
    key_public = openssl("pkey", "-pubout", "-outform", "DER", "-passin", "pass:", data=key)
    openssl("pkey", "-check", "-noout", "-passin", "pass:", data=key)
    if sha256(key_public) != metadata["public_key_sha256"]:
        raise ValueError("Private key does not match the leaf certificate")
    return metadata


def validate_chain(cert, *, name, ca=None, min_valid_seconds=7 * 86400):
    """Validate public material independently of the key source/provider."""
    name = pqtls.hostname(name)
    if not 0 <= min_valid_seconds <= 366 * 86400:
        raise ValueError("Validity window must be between 0 and 366 days")
    chain = certificate_bundle(cert, 16)
    if ca is not None:
        certificate_bundle(ca, 512)
    leaf = chain[0] + b"\n"
    public = openssl("x509", "-pubkey", "-noout", data=leaf)
    public_der = openssl("pkey", "-pubin", "-outform", "DER", data=public)
    san = openssl("x509", "-noout", "-ext", "subjectAltName", data=leaf)
    constraints = openssl("x509", "-noout", "-ext", "basicConstraints", data=leaf)
    if b"DNS:" not in san or b"CA:TRUE" in constraints:
        raise ValueError("Leaf must be a server certificate with a DNS subjectAltName")
    for certificate in chain:
        openssl("x509", "-noout", "-checkend", str(min_valid_seconds), data=certificate)
    with tempfile.TemporaryDirectory(prefix="kemgate-validate-") as temp:
        directory = Path(temp)
        (directory / "leaf.pem").write_bytes(leaf)
        args = ["verify", "-auth_level", "2", "-purpose", "sslserver", "-verify_hostname", name]
        if ca is not None:
            (directory / "ca.pem").write_bytes(ca)
            args += ["-CAfile", directory / "ca.pem", "-no-CApath", "-no-CAstore"]
        if len(chain) > 1:
            (directory / "chain.pem").write_bytes(b"\n".join(chain[1:]) + b"\n")
            args += ["-untrusted", directory / "chain.pem"]
        openssl(*args, directory / "leaf.pem")
    der = openssl("x509", "-outform", "DER", data=leaf)
    fields = openssl("x509", "-noout", "-serial", "-dates", data=leaf).decode("ascii").splitlines()
    return {"certificate_sha256": sha256(der), "public_key_sha256": sha256(public_der),
            "server_name": name, "chain_certificates": len(chain),
            **dict(line.split("=", 1) for line in fields)}


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_file(path, data, mode=0o600, gid=None):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, "wb") as handle:
        if gid is not None:
            os.fchown(handle.fileno(), -1, gid)
        os.fchmod(handle.fileno(), mode)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


class Store:
    def __init__(self, path, *, reader_gid=10001):
        self.path = Path(path).absolute()
        if not 0 <= reader_gid < 2**32 - 1:
            raise ValueError("Invalid reader group ID")
        self.gid = reader_gid

    def safe_directory(self, path, *, create=False):
        if create and not path.exists():
            path.mkdir(mode=0o750)
            os.chown(path, -1, self.gid)
            path.chmod(0o750)
        details = path.lstat()
        if (not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid()
                or details.st_gid != self.gid or stat.S_IMODE(details.st_mode) & 0o027):
            raise ValueError("Store directories must be operator-owned, with reader group and mode 0750 or stricter")

    @contextlib.contextmanager
    def locked(self, *, create=False):
        self.safe_directory(self.path, create=create)
        self.safe_directory(self.path / "releases", create=create)
        descriptor = os.open(self.path / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o600:
                raise ValueError("Invalid store lock file")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("Another certificate operation holds the store lock") from None
            yield self
        finally:
            os.close(descriptor)

    def current(self):
        target = os.readlink(self.path / "current")
        self.release(target)
        return target

    def release(self, target):
        if not isinstance(target, str) or not RELEASE.fullmatch(target):
            raise ValueError("Invalid release reference")
        directory = self.path / target
        self.safe_directory(directory)
        for name in ("fullchain.pem", "privkey.pem", "metadata.json"):
            details = (directory / name).lstat()
            if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
                    or details.st_gid != self.gid or stat.S_IMODE(details.st_mode) & 0o027):
                raise ValueError("Release files must be operator-owned regular files with restricted access")
        return directory

    def metadata(self, target):
        directory = self.release(target)
        metadata = json.loads((directory / "metadata.json").read_text())
        certificate = read_pem(directory / "fullchain.pem")
        leaf = CERTIFICATE.search(certificate)
        if (not leaf or not isinstance(metadata, dict)
                or not re.fullmatch(r"[a-f0-9]{64}", metadata.get("certificate_sha256", ""))
                or not re.fullmatch(r"[a-f0-9]{64}", metadata.get("public_key_sha256", ""))
                or sha256(openssl("x509", "-outform", "DER", data=leaf.group(0))) != metadata["certificate_sha256"]):
            raise ValueError("Stored certificate metadata mismatch")
        public = openssl("pkey", "-pubout", "-outform", "DER", "-passin", "pass:",
                         data=read_pem(directory / "privkey.pem"))
        if sha256(public) != metadata["public_key_sha256"]:
            raise ValueError("Stored private key differs from validated metadata")
        return metadata

    def stage(self, cert, key, metadata):
        target = "releases/" + uuid.uuid4().hex
        directory = self.path / target
        directory.mkdir(mode=0o750)
        os.chown(directory, -1, self.gid)
        directory.chmod(0o750)
        try:
            for name, data in (("fullchain.pem", cert), ("privkey.pem", key),
                               ("metadata.json", (json.dumps(metadata, indent=2) + "\n").encode())):
                write_file(directory / name, data, 0o440, self.gid)
            sync_directory(directory)
            sync_directory(self.path / "releases")
        except BaseException:
            shutil.rmtree(directory)
            raise
        return target

    def select(self, target):
        self.release(target)
        temporary = self.path / (".current-" + uuid.uuid4().hex)
        try:
            temporary.symlink_to(target)
            os.replace(temporary, self.path / "current")
            sync_directory(self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def journal(self, value=None):
        path = self.path / "pending.json"
        if value is None:
            return json.loads(path.read_text()) if path.exists() else None
        temporary = self.path / (".pending-" + uuid.uuid4().hex)
        try:
            write_file(temporary, (json.dumps(value, indent=2) + "\n").encode())
            os.link(temporary, path, follow_symlinks=False)
            sync_directory(self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def clear_journal(self):
        (self.path / "pending.json").unlink()
        sync_directory(self.path)


class Nginx(credentials.RuntimeAdapter):
    identifier = "reference-nginx"

    def __init__(self, store, *, container, connect, server_name, ca_file=None,
                 network="host", client=ROOT / "bin/pqtls-healthcheck", path="/", status=200,
                 timeout=15):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
            raise ValueError("Invalid container name or ID")
        self.store = store
        self.container = container
        self.connect = pqtls.endpoint(connect)
        self.name = pqtls.hostname(server_name)
        self.ca_file = Path(ca_file).resolve(strict=True) if ca_file else None
        if self.ca_file:
            certificate_bundle(read_pem(self.ca_file), 512)
        self.network = network
        self.client = Path(client).resolve(strict=True)
        self.path, self.status, self.timeout = path, status, timeout
        parsed = urlsplit(path)
        if (not path.startswith("/") or path.startswith("//") or parsed.scheme or parsed.netloc
                or parsed.fragment or any(ord(char) <= 32 or ord(char) == 127 for char in path)
                or not 200 <= status <= 299 or not 2 <= timeout <= 60
                or not self.client.is_file() or not os.access(self.client, os.X_OK)
                or any("," in str(value) for value in (self.client, self.ca_file) if value)):
            raise ValueError("Invalid health-check options or binary; run make bin/pqtls-healthcheck")

    def command(self, *args):
        result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise RuntimeError("Docker/Nginx operation failed: " + str(args[0]))
        return result.stdout

    def expected_keys(self):
        return [['"/certs/current/privkey.pem"'], ["/certs/current/privkey.pem"]]

    def preflight(self, *, recovering=False):
        details = json.loads(self.command("inspect", self.container))[0]
        if (not details["State"]["Running"] or details["Config"]["User"] != "10001:10001"
                or details["Config"]["Entrypoint"] != ["nginx"]
                or details["Config"]["Cmd"] != ["-g", "daemon off;"]):
            raise ValueError("Adapter requires the reference running Nginx command and UID 10001:10001")
        mounts = [mount for mount in details["Mounts"]
                  if mount["Destination"] == "/certs" or mount["Destination"].startswith("/certs/")]
        if (len(mounts) != 1 or mounts[0]["Type"] != "bind" or mounts[0]["RW"]
                or mounts[0]["Destination"] != "/certs"
                or Path(mounts[0]["Source"]).resolve() != self.store.path.resolve()
                or self.store.gid != 10001):
            raise ValueError("Mount the dedicated store directory read-only at /certs, with reader GID 10001")
        self.container = details["Id"]
        self.image = details["Image"]
        if not recovering:
            config = self.command("exec", self.container, "nginx", "-T")
            certificates = re.findall(r'^\s*ssl_certificate\s+([^;]+);', config, re.MULTILINE)
            keys = re.findall(r'^\s*ssl_certificate_key\s+("[^"\r\n]+"|[^;\r\n]+);', config, re.MULTILINE)
            if (certificates not in [['"/certs/current/fullchain.pem"'], ["/certs/current/fullchain.pem"]]
                    or keys not in self.expected_keys()):
                raise ValueError("Certificate/key directives differ from the selected runtime adapter")
        return {"runtime_adapter": self.identifier, "container_id": self.container, "image_id": self.image, "connect": self.connect,
                "server_name": self.name, "network": self.network, "path": self.path, "status": self.status,
                "ca_sha256": sha256(read_pem(self.ca_file)) if self.ca_file else "system"}

    def reload(self):
        self.command("exec", self.container, "nginx", "-t")
        self.command("exec", self.container, "nginx", "-s", "reload")

    def health(self, fingerprint):
        name = "kemgate-health-" + uuid.uuid4().hex
        args = ["docker", "run", "--rm", "--pull", "never", "--name", name,
                "--label", "kemgate.health=true", "--network", self.network,
                "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", "128m", "--cpus", "0.5",
                "--pids-limit", "32", "--entrypoint", "/healthcheck",
                "--mount", f"type=bind,src={self.client},dst=/healthcheck,readonly"]
        if self.ca_file:
            args += ["--mount", f"type=bind,src={self.ca_file},dst=/ca.pem,readonly"]
        args += [self.image, "--connect", self.connect, "--server-name", self.name,
                 "--certificate-sha256", fingerprint, "--path", self.path, "--status", str(self.status)]
        if self.ca_file:
            args += ["--ca", "/ca.pem"]
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=9)
            observation = json.loads(result.stdout)
            if (result.returncode or not observation.get("passed")
                    or observation.get("certificate_sha256") != fingerprint
                    or observation.get("group") != pqtls.PQ_GROUP
                    or not observation.get("certificate_verified")
                    or observation.get("http_status") != self.status
                    or observation.get("session_resumed") is not False):
                raise RuntimeError("Authenticated certificate/HTTP health check failed")
            return observation
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=10, check=False)

    def wait(self, fingerprint):
        deadline = time.monotonic() + self.timeout
        consecutive = 0
        while True:
            try:
                observed = self.health(fingerprint)
                consecutive += 1
                if consecutive >= 3:
                    return {**observed, "consecutive_confirmations": consecutive}
            except (RuntimeError, ValueError, subprocess.SubprocessError):
                consecutive = 0
            if time.monotonic() >= deadline:
                raise RuntimeError("Expected certificate/HTTP health not confirmed three times before timeout") from None
            time.sleep(0.2)


class RotationError(RuntimeError):
    def __init__(self, *, rollback_verified, cause="Activation failed"):
        super().__init__("Rotation failed; previous release restored" if rollback_verified
                         else "Rotation failed; recovery required (pending.json retained)")
        self.rollback_verified = rollback_verified
        self.cause = cause


RUNTIME_ADAPTERS = {Nginx.identifier: Nginx}


def recover(store, adapter, context):
    journal = store.journal()
    if not journal:
        raise ValueError("No interrupted transaction to recover")
    recorded_context = dict(journal["context"])
    if context.get("runtime_adapter") == "reference-nginx":
        recorded_context.setdefault("runtime_adapter", "reference-nginx")
    if recorded_context != context or store.current() not in {journal["previous"], journal["candidate"]}:
        raise ValueError("Recovery context differs from the interrupted transaction")
    previous = store.metadata(journal["previous"])
    store.select(journal["previous"])
    adapter.reload()
    observation = adapter.wait(previous["certificate_sha256"])
    store.clear_journal()
    return {"passed": True, "recovered": True, "release": journal["previous"], "health": observation}


def rotate(store, adapter, context, cert, key, metadata):
    if store.journal():
        raise ValueError("Interrupted transaction exists; run recover before another rotation")
    previous = store.current()
    old = store.metadata(previous)
    if metadata["certificate_sha256"] == old["certificate_sha256"]:
        return {"passed": True, "changed": False, "release": previous, "key_changed": False,
                "health": adapter.health(old["certificate_sha256"])}
    adapter.health(old["certificate_sha256"])
    candidate = store.stage(cert, key, metadata)
    store.journal({"previous": previous, "candidate": candidate, "context": context,
                   "created_at": datetime.now(timezone.utc).isoformat()})
    try:
        store.select(candidate)
        adapter.reload()
        observed = adapter.wait(metadata["certificate_sha256"])
    except BaseException as exc:
        try:
            recover(store, adapter, context)
        except BaseException:
            raise RotationError(rollback_verified=False, cause=str(exc) or "Interrupted") from None
        raise RotationError(rollback_verified=True, cause=str(exc) or "Interrupted") from None
    store.clear_journal()
    return {"passed": True, "changed": True, "release": candidate, "previous_release": previous,
            "key_changed": metadata["public_key_sha256"] != old["public_key_sha256"], "health": observed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("providers", help="Show implemented adapters and explicit integration requirements")
    inspect = commands.add_parser("inspect", help="Inspect public certificates without installing or trusting them")
    inspect.add_argument("--cert", type=Path, required=True)
    inspect.add_argument("--cert-format", default="auto", choices=("auto", "pem", "der", "pkcs7"))
    for operation in ("check", "init", "rotate", "recover", "status"):
        command = commands.add_parser(operation)
        if operation != "check":
            command.add_argument("--store", type=Path, required=True)
            command.add_argument("--reader-gid", type=int, default=10001)
        if operation in {"check", "init", "rotate"}:
            source = command.add_mutually_exclusive_group(required=True)
            source.add_argument("--cert", type=Path)
            source.add_argument("--pkcs12", type=Path)
            key_source = command.add_mutually_exclusive_group()
            key_source.add_argument("--key", type=Path)
            key_source.add_argument("--key-ref", help="Provider key handle; requires an installed matching adapter")
            command.add_argument("--cert-format", default="auto", choices=("auto", "pem", "der", "pkcs7"))
            command.add_argument("--chain", type=Path, action="append", default=[])
            command.add_argument("--password-file", type=Path)
            command.add_argument("--allow-legacy-pkcs12", action="store_true")
            command.add_argument("--adapter", default="reference-openssl")
            command.add_argument("--min-valid-seconds", type=int, default=7 * 86400)
        if operation != "status":
            command.add_argument("--server-name", required=True)
            command.add_argument("--ca-file", type=Path)
        if operation in {"rotate", "recover"}:
            command.add_argument("--container", required=True)
            command.add_argument("--connect", required=True)
            command.add_argument("--network", default="host")
            command.add_argument("--client", type=Path, default=ROOT / "bin/pqtls-healthcheck")
            command.add_argument("--path", default="/")
            command.add_argument("--status", type=int, default=200)
            command.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    try:
        if args.operation == "providers":
            print(json.dumps({"adapters": [a.capabilities() for a in credentials.REGISTRY.adapters.values()],
                              "integration_contracts": credentials.INTEGRATIONS}, indent=2))
            return 0
        if args.operation == "inspect":
            certs = credentials.decode_certificates(credentials.read_input(args.cert), args.cert_format)
            infos = [credentials.inspect_certificate(cert) for cert in certs]
            allowed = credentials.REGISTRY.get("reference-openssl").capabilities()["public_key_algorithms"]
            print(json.dumps({"inspected": True, "trusted": False, "installed": False, "certificates": infos,
                              "reference_algorithm_compatible": all(i["family"] in allowed for i in infos),
                              "note": "Parsing is not chain validation or TLS interoperability evidence"}, indent=2))
            return 0
        # Freeze trust input for the whole operation, including rollback.
        with tempfile.TemporaryDirectory(prefix="kemgate-operation-") as temp:
            ca = (credentials.trust_input(credentials.read_input(args.ca_file))
                  if getattr(args, "ca_file", None) else None)
            if ca is not None:
                certificate_bundle(ca, 512)
            ca_file = None
            if ca is not None:
                ca_file = Path(temp) / "ca.pem"
                ca_file.write_bytes(ca)
                ca_file.chmod(0o444)
            if args.operation in {"check", "init", "rotate"}:
                adapter = credentials.REGISTRY.get(args.adapter)
                password = credentials.read_input(args.password_file, secret=True) if args.password_file else b""
                prepared = adapter.prepare(
                    credentials.read_input(args.pkcs12 or args.cert),
                    (credentials.KeyReference.parse(args.key_ref) if args.key_ref
                     else credentials.read_input(args.key) if args.key else None),
                    form="pkcs12" if args.pkcs12 else args.cert_format,
                    chain=[(credentials.read_input(path), "auto") for path in args.chain], password=password,
                    legacy_pkcs12=args.allow_legacy_pkcs12,
                )
                cert, key = prepared.fullchain, prepared.private_key
                if key is None or prepared.key_reference is not None or prepared.runtime_adapter not in RUNTIME_ADAPTERS:
                    raise ValueError("Credential recognized; installation requires its provider-specific store/runtime driver")
                metadata = adapter.validate(prepared, name=args.server_name, ca=ca,
                                            min_valid_seconds=args.min_valid_seconds)
                metadata.update(credential_adapter=adapter.identifier, source_format=prepared.source_format,
                                public_key_algorithm=prepared.certificates[0]["public_key_algorithm"])
            if args.operation == "check":
                result = {"passed": True, **metadata}
            else:
                store = Store(args.store, reader_gid=args.reader_gid)
                with store.locked(create=args.operation == "init"):
                    if args.operation == "init":
                        if (store.path / "current").is_symlink() or (store.path / "current").exists() or store.journal():
                            raise ValueError("Store is already initialized or needs recovery")
                        selected = store.stage(cert, key, metadata)
                        store.select(selected)
                        result = {"passed": True, "release": selected, **metadata}
                    elif args.operation == "status":
                        selected = store.current()
                        result = {"release": selected, "pending_recovery": bool(store.journal()),
                                  **store.metadata(selected)}
                    else:
                        driver = RUNTIME_ADAPTERS[prepared.runtime_adapter] if args.operation == "rotate" else Nginx
                        adapter = driver(store, container=args.container, connect=args.connect,
                                        server_name=args.server_name, ca_file=ca_file,
                                        network=args.network, client=args.client, path=args.path,
                                        status=args.status, timeout=args.timeout)
                        context = adapter.preflight(recovering=args.operation == "recover")
                        result = (recover(store, adapter, context) if args.operation == "recover"
                                  else rotate(store, adapter, context, cert, key, metadata))
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        result = {"passed": False, "error": str(exc)}
        if isinstance(exc, RotationError):
            result.update(rollback_verified=exc.rollback_verified, recovery_required=not exc.rollback_verified)
            result["cause"] = exc.cause
        print(json.dumps(result, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
