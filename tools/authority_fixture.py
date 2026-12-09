"""Disposable external-authority chain and import formats for tests only."""

import subprocess
from pathlib import Path


def create(directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700, exist_ok=True)
    def run(*args):
        result = subprocess.run(["openssl", *map(str, args)], cwd=directory,
                                capture_output=True, timeout=20)
        if result.returncode:
            raise RuntimeError("External authority fixture generation failed")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "2", "-subj", "/CN=Disposable external root",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "root.key", "-out", "root.pem")
    for role, subject, issuer in (("issuer", "Disposable external issuing CA", "root"),
                                   ("server", "pqtls.test", "issuer")):
        args = ["req", "-new", "-newkey"]
        args += ["rsa:2048"] if role == "server" else ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        run(*args, "-nodes", "-subj", "/CN=" + subject, "-keyout", role + ".key", "-out", role + ".csr")
        extension = ("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
                     if role == "issuer" else "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                     "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:pqtls.test\n")
        (directory / (role + ".ext")).write_text(extension)
        run("x509", "-req", "-in", role + ".csr", "-CA", issuer + ".pem", "-CAkey", issuer + ".key",
            "-CAcreateserial", "-days", "2", "-extfile", role + ".ext", "-out", role + ".pem")
    (directory / "fullchain.pem").write_bytes((directory / "server.pem").read_bytes() + (directory / "issuer.pem").read_bytes())
    # Deliberately unordered issuer bundle, including a root that must not become trusted implicitly.
    (directory / "issuers.pem").write_bytes((directory / "root.pem").read_bytes() + (directory / "issuer.pem").read_bytes())
    (directory / "password.txt").write_bytes(b"disposable-import-test\n")
    (directory / "password.txt").chmod(0o600)
    run("x509", "-in", "server.pem", "-outform", "DER", "-out", "server.cer")
    run("x509", "-in", "root.pem", "-outform", "DER", "-out", "root.cer")
    run("crl2pkcs7", "-nocrl", "-certfile", "issuers.pem", "-outform", "DER", "-out", "issuers.p7b")
    run("pkey", "-in", "server.key", "-aes-256-cbc", "-passout", "file:password.txt", "-out", "encrypted.key")
    run("pkey", "-in", "server.key", "-outform", "DER", "-out", "server.der.key")
    run("pkcs12", "-export", "-in", "server.pem", "-inkey", "server.key", "-certfile", "issuers.pem",
        "-passout", "file:password.txt", "-out", "server.pfx")
    for path in directory.iterdir():
        if path.is_file():
            path.chmod(0o600)
