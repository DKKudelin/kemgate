"""Credential formats and crypto-provider extension point; no trust-store changes.

Adapters describe actual runtime/verification capabilities. Recognizing a file or
an algorithm is separate from installing it in a particular TLS runtime.
"""

import abc
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")
PKCS7 = re.compile(rb"-----BEGIN PKCS7-----\s+[A-Za-z0-9+/=\r\n]+-----END PKCS7-----")
KEY = re.compile(rb"-----BEGIN (?P<kind>(?:RSA |EC )?PRIVATE KEY)-----\s+"
                 rb"[A-Za-z0-9+/=\r\n]+-----END (?P=kind)-----")
ENCRYPTED_KEY = re.compile(rb"-----BEGIN ENCRYPTED " rb"PRIVATE KEY-----\s+"
                          rb"[A-Za-z0-9+/=\r\n]+-----END ENCRYPTED PRIVATE KEY-----")
KEY_BLOCK = re.compile(rb"-----BEGIN (?P<kind>(?:RSA |EC |ENCRYPTED )?PRIVATE KEY)-----"
                       rb"[\s\S]+?-----END (?P=kind)-----")
MAX_BYTES = 1024 * 1024


def read_input(path, *, secret=False):
    descriptor = os.open(Path(path).resolve(strict=True), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Credential input must be a regular file")
        if secret and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError("Password file must be operator-owned and accessible only to its owner")
        data = handle.read((4096 if secret else MAX_BYTES) + 1)
    if len(data) > (4096 if secret else MAX_BYTES) or not data and not secret:
        raise ValueError("Credential input is empty or exceeds its size limit")
    if secret:
        data = data.removesuffix(b"\n").removesuffix(b"\r")
        if any(c in data for c in (b"\n", b"\r", b"\x00")):
            raise ValueError("Password file must contain one line without NUL")
    return data


def crypto(*args, data, password=None):
    reader = None
    try:
        if password is not None:
            if len(password) > 4095 or any(c in password for c in (b"\n", b"\r", b"\x00")):
                raise ValueError("Unsupported password encoding")
            reader, writer = os.pipe()
            try:
                os.write(writer, password + b"\n")
            finally:
                os.close(writer)
        command = ["openssl", *map(str, args)]
        if reader is not None:
            command += ["-passin", f"fd:{reader}"]
        result = subprocess.run(command, input=data, capture_output=True, timeout=15,
                                pass_fds=(reader,) if reader is not None else (), check=False)
        if result.returncode or len(result.stdout) > 3 * MAX_BYTES:
            raise ValueError("Credential conversion failed; check format, password and required crypto provider")
        return result
    finally:
        if reader is not None:
            os.close(reader)


def pem_certificates(data, *, maximum=16):
    result = CERT.findall(data)
    if not result or len(result) > maximum or CERT.sub(b"", data).strip():
        raise ValueError("Certificate bundle must contain certificates only; private keys are forbidden")
    return [crypto("x509", "-outform", "PEM", data=cert).stdout for cert in result]


def single_der(data):
    # Check only the top-level DER frame; OpenSSL parses the ASN.1 contents.
    if len(data) < 2 or data[0] != 0x30:
        raise ValueError("Expected one DER sequence")
    length = data[1]
    offset = 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 4 or len(data) < 2 + count or data[2] == 0:
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[2:2 + count], "big")
        offset += count
        if length < 128:
            raise ValueError("Noncanonical DER length")
    if offset + length != len(data):
        raise ValueError("DER contains trailing or truncated data")


def decode_certificates(data, form="auto", *, maximum=16):
    if form == "auto":
        stripped = data.lstrip()
        if stripped.startswith(b"-----BEGIN CERTIFICATE-----"):
            form = "pem"
        elif stripped.startswith(b"-----BEGIN PKCS7-----"):
            form = "pkcs7-pem"
        else:
            try:
                return decode_certificates(data, "der", maximum=maximum)
            except ValueError:
                return decode_certificates(data, "pkcs7-der", maximum=maximum)
    if form == "pem":
        return pem_certificates(data, maximum=maximum)
    if form == "der":
        single_der(data)
        pem = crypto("x509", "-inform", "DER", "-outform", "PEM", data=data).stdout
        if crypto("x509", "-outform", "DER", data=pem).stdout != data:
            raise ValueError("DER certificate has trailing or noncanonical data")
        return [pem]
    if form in {"pkcs7", "pkcs7-pem", "pkcs7-der"}:
        inform = "PEM" if form.endswith("pem") or form == "pkcs7" and data.lstrip().startswith(b"-----") else "DER"
        if inform == "DER":
            single_der(data)
        elif not PKCS7.fullmatch(data.strip()):
            raise ValueError("Expected one PEM PKCS#7 container without extra material")
        output = crypto("pkcs7", "-inform", inform, "-print_certs", data=data).stdout
        certs = CERT.findall(output)
        if not certs or len(certs) > maximum:
            raise ValueError("PKCS#7 certificate count is outside supported bounds")
        return [crypto("x509", "-outform", "PEM", data=cert).stdout for cert in certs]
    raise ValueError("Unknown certificate format")


def algorithm_family(public, signature=""):
    value = (public + " " + signature).lower()
    if "gost" in value or "1.2.643." in value:
        return "gost"
    if "ed448" in value:
        return "ed448"
    return {"rsaEncryption": "rsa", "rsassaPss": "rsa-pss", "id-ecPublicKey": "ecdsa",
            "ED25519": "ed25519", "ED448": "ed448"}.get(public, "other")


def trust_input(data):
    # Preserve the exact PEM snapshot hash used in 0.5 recovery journals.
    if data.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
        pem_certificates(data, maximum=512)
        return data
    return b"".join(decode_certificates(data, maximum=512))


def inspect_certificate(cert):
    text = crypto("x509", "-noout", "-text", data=cert).stdout.decode("utf-8", errors="replace")
    def field(pattern):
        match = re.search(pattern, text, re.MULTILINE)
        return match.group(1).strip() if match else "unknown"
    public = field(r"^\s+Public Key Algorithm: ([^\r\n]+)$")
    signature = field(r"^\s+Signature Algorithm: ([^\r\n]+)$")
    names = crypto("x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253", data=cert).stdout.decode().splitlines()
    der = crypto("x509", "-outform", "DER", data=cert).stdout
    return {"certificate_sha256": hashlib.sha256(der).hexdigest(),
            "public_key_algorithm": public, "signature_algorithm": signature,
            "family": algorithm_family(public, signature),
            **dict(line.split("=", 1) for line in names),
            "is_ca": "CA:TRUE" in text}


@dataclass
class KeyReference:
    kind: str  # file / pkcs11 / cryptopro-container / os-store
    locator: str  # A handle, never a PIN, password or private-key value.

    @classmethod
    def parse(cls, value):
        kind, separator, locator = value.partition(":")
        if (not separator or not locator or not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", kind)
                or any(ord(char) < 32 for char in value)
                or re.search(r"(?:^|[;?&])(?:pin-value|password|pin)=", locator, re.IGNORECASE)):
            raise ValueError("Invalid key reference; keep PIN/password in a separate secret reference")
        return cls(kind, value)


@dataclass
class PreparedCredential:
    fullchain: bytes
    private_key: bytes | None = field(repr=False)
    source_format: str
    certificates: list
    key_reference: KeyReference | None = None
    runtime_adapter: str = "reference-nginx"


class RuntimeAdapter(abc.ABC):
    """TLS driver contract, including provider-specific authenticated evidence."""
    identifier = ""

    @abc.abstractmethod
    def preflight(self, *, recovering=False):
        raise NotImplementedError

    @abc.abstractmethod
    def reload(self):
        raise NotImplementedError

    @abc.abstractmethod
    def health(self, fingerprint):
        raise NotImplementedError

    @abc.abstractmethod
    def wait(self, fingerprint):
        raise NotImplementedError


class CredentialAdapter(abc.ABC):
    """Provider SDK. Runtime activation and authenticated probing are separate.

    A new adapter must publish its key sources and a tested runtime/verification
    implementation; returning a parsed certificate never establishes TLS support.
    """
    identifier = ""

    @abc.abstractmethod
    def capabilities(self):
        raise NotImplementedError

    @abc.abstractmethod
    def prepare(self, certificate, key=None, *, form="auto", chain=(), password=b"", legacy_pkcs12=False):
        raise NotImplementedError

    @abc.abstractmethod
    def validate(self, prepared, *, name, ca=None, min_valid_seconds=7 * 86400):
        """Return public certificate/key metadata using this provider's verifier."""
        raise NotImplementedError


class ReferenceOpenSSL(CredentialAdapter):
    identifier = "reference-openssl"

    def capabilities(self):
        return {"id": self.identifier, "state": "implemented", "key_sources": ["pem", "der", "pkcs12"],
                "certificate_formats": ["pem", "der", "pkcs7", "pkcs12"],
                "public_key_algorithms": ["rsa", "ecdsa", "ed25519"],
                "runtime": "reference Nginx/OpenSSL", "verification": "Go authenticated hybrid TLS/HTTP",
                "external_provider_loading": False}

    def validate(self, prepared, *, name, ca=None, min_valid_seconds=7 * 86400):
        # Late binding reuses the established reference validation policy without
        # making external adapters depend on OpenSSL's algorithms or key files.
        from certificates import validate_pair
        return validate_pair(prepared.fullchain, prepared.private_key, name=name, ca=ca,
                             min_valid_seconds=min_valid_seconds)

    def prepare(self, certificate, key=None, *, form="auto", chain=(), password=b"", legacy_pkcs12=False):
        if isinstance(key, KeyReference):
            raise ValueError("Non-exportable key reference requires its provider-specific credential/runtime adapter")
        if form == "pkcs12":
            single_der(certificate)
            if key is not None:
                raise ValueError("PKCS#12 supplies its own key; do not combine it with --key")
            legacy = ["-legacy"] if legacy_pkcs12 else []
            info = crypto("pkcs12", *legacy, "-info", "-noout", data=certificate, password=password)
            if not re.search(rb"^MAC:\s", info.stderr, re.MULTILINE):
                raise ValueError("PKCS#12 requires an integrity MAC; unsigned bags are not accepted")
            output = crypto("pkcs12", *legacy, "-noenc", data=certificate, password=password).stdout
            keys = [m.group(0) for m in KEY.finditer(output)]
            certs = [m.group(0) for m in CERT.finditer(output)]
            if len(keys) != 1 or not 1 <= len(certs) <= 16:
                raise ValueError("PKCS#12 must contain exactly one private key and 1..16 certificates")
            certs = [crypto("x509", "-outform", "PEM", data=cert).stdout for cert in certs]
            key = keys[0]
        else:
            if legacy_pkcs12:
                raise ValueError("Legacy container decoding applies only to PKCS#12")
            certs = decode_certificates(certificate, form)
            if key is None:
                raise ValueError("A separate private key is required")
            stripped = key.strip()
            if stripped.startswith(b"-----") and (not KEY_BLOCK.fullmatch(stripped)
                    or stripped.count(b"-----BEGIN ") != 1 or stripped.count(b"-----END ") != 1):
                raise ValueError("Expected one PEM private key without extra material")
            if not stripped.startswith(b"-----"):
                single_der(key)
        for data, chain_form in chain:
            certs.extend(decode_certificates(data, chain_form))
        if len(certs) > 16:
            raise ValueError("At most 16 input certificates are supported")
        # Diagnose unsupported algorithms before attempting key extraction/decryption.
        infos = [inspect_certificate(cert) for cert in certs]
        allowed = set(self.capabilities()["public_key_algorithms"])
        if any(info["family"] not in allowed for info in infos):
            families = sorted({info["family"] for info in infos if info["family"] not in allowed})
            raise ValueError("A separate crypto/runtime adapter is required for: " + ", ".join(families))
        normalized_key = crypto("pkey", "-outform", "PEM", data=key, password=password).stdout
        public = crypto("pkey", "-pubout", "-outform", "DER", data=normalized_key, password=b"").stdout
        unique = {info["certificate_sha256"]: (cert, info) for cert, info in zip(certs, infos)}
        leaves = []
        for cert, info in unique.values():
            if info["is_ca"]:
                continue
            pub_pem = crypto("x509", "-pubkey", "-noout", data=cert).stdout
            if crypto("pkey", "-pubin", "-outform", "DER", data=pub_pem).stdout == public:
                leaves.append((cert, info))
        if len(leaves) != 1:
            raise ValueError("Expected exactly one server certificate matching the private key")
        ordered = [leaves[0]]
        remaining = {fp: pair for fp, pair in unique.items() if fp != leaves[0][1]["certificate_sha256"]}
        while remaining:
            child, child_info = ordered[-1]
            parents = [(fp, pair) for fp, pair in remaining.items()
                       if pair[1]["is_ca"] and pair[1]["subject"] == child_info["issuer"]
                       and verifies_parent(child, pair[0])]
            if len(parents) != 1:
                raise ValueError("Certificate chain is unrelated, incomplete or ambiguous; supply one issuer path")
            fp, parent = parents[0]
            ordered.append(parent)
            del remaining[fp]
        # Do not serve a self-signed root, and never turn a bundled root into trust.
        if (len(ordered) > 1 and ordered[-1][1]["subject"] == ordered[-1][1]["issuer"]
                and verifies_parent(ordered[-1][0], ordered[-1][0])):
            ordered.pop()
        return PreparedCredential(b"".join(cert for cert, _ in ordered), normalized_key,
                                  form, [info for _, info in ordered])


def verifies_parent(child, parent):
    with tempfile.TemporaryDirectory(prefix="kemgate-chain-") as temp:
        directory = Path(temp)
        (directory / "child.pem").write_bytes(child)
        (directory / "parent.pem").write_bytes(parent)
        try:
            crypto("verify", "-partial_chain", "-check_ss_sig", "-purpose", "any", "-trusted", directory / "parent.pem",
                   "-no-CAfile", "-no-CApath", "-no-CAstore", directory / "child.pem", data=b"")
            return True
        except ValueError:
            return False


class AdapterRegistry:
    def __init__(self):
        self.adapters = {}

    def register(self, adapter):
        if not isinstance(adapter, CredentialAdapter) or not adapter.identifier or adapter.identifier in self.adapters:
            raise ValueError("Invalid or duplicate credential adapter")
        self.adapters[adapter.identifier] = adapter

    def get(self, identifier):
        if identifier not in self.adapters:
            raise ValueError("Crypto adapter is not installed: " + identifier)
        return self.adapters[identifier]


REGISTRY = AdapterRegistry()
REGISTRY.register(ReferenceOpenSSL())
INTEGRATIONS = [
    {"id": "gost-cryptopro", "state": "vendor_acceptance_required", "families": ["gost"],
     "bringup_cli": "tools/cryptopro.py", "gost_handshake_tested": False,
     "requirements": ["provider/SDK", "compatible TLS runtime", "authenticated TLS verifier", "client interoperability tests"]},
    {"id": "pkcs11-hsm", "state": "optional_software_token_pilot", "key_sources": ["pkcs11 URI", "non-exportable key"],
     "cli": "tools/pkcs11.py", "runtime": "optional pkcs11-provider image", "private_key_export": False,
     "requirements": ["operator provider profile", "provisioned token and PIN file", "hardware integration tests"]},
    {"id": "os-certificate-store", "state": "integration_required", "key_sources": ["OS store handle"],
     "requirements": ["platform SDK", "runtime key handle", "authenticated TLS verification"]},
    {"id": "jks-jceks", "state": "integration_required", "key_sources": ["Java keystore alias"],
     "requirements": ["keystore codec or explicit PKCS#12 export", "alias selection", "password secret references"]},
]
