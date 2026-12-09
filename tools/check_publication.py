#!/usr/bin/env python3
"""Check Git's publishable file set and pinned source metadata without printing secrets."""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 10 * 1024 * 1024
FORBIDDEN_DIRS = {".runtime", "dist", "bin", "__pycache__", "node_modules", ".ssh", "output"}
FORBIDDEN_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks", ".pyc", ".tar", ".gz", ".zip"}
FORBIDDEN_NAMES = {".env", ".netrc", ".git-credentials", "id_rsa", "id_ed25519"}
SECRET_PATTERNS = (
    re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE" + rb" KEY-----"),
    re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
)


def file_errors(root, name):
    path = root / name
    errors = []
    if path.is_symlink():
        return ["symlink"]
    if not path.is_file():
        return ["not a regular file"]
    if (set(Path(name).parts) & FORBIDDEN_DIRS or path.suffix.lower() in FORBIDDEN_SUFFIXES
            or path.name in FORBIDDEN_NAMES or path.name.startswith(".env.")):
        errors.append("private or generated path")
    if path.stat().st_size > MAX_BYTES:
        return errors + ["file larger than 10 MiB"]
    data = path.read_bytes()
    if any(pattern.search(data) for pattern in SECRET_PATTERNS):
        errors.append("credential-shaped content")
    if b"\x00" in data:
        errors.append("binary content")
    return errors


def metadata_errors(root):
    errors = []
    lock = json.loads((root / "sources.lock.json").read_text())
    docker = (root / "Dockerfile").read_text()
    if docker.count("FROM " + lock["base_image"]) != 2:
        errors.append("Docker base differs from sources.lock.json")
    if lock["openssl_source"] not in docker or lock["openssl_sha256"] not in docker:
        errors.append("OpenSSL source differs from sources.lock.json")
    if (root / ".go-version").read_text().strip() != lock["go_minimum_version"]:
        errors.append("Go version differs from sources.lock.json")
    if f'go {lock["go_minimum_version"]}\n' not in (root / "tools/loadclient/go.mod").read_text():
        errors.append("Go module differs from sources.lock.json")
    optional = lock.get("optional_pkcs11", {})
    provider = (root / "integrations/pkcs11/Dockerfile").read_text()
    if not optional or optional.get("source", "missing") not in provider or optional.get("sha256", "missing") not in provider:
        errors.append("Optional PKCS#11 source differs from sources.lock.json")
    return errors


def main():
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, capture_output=True, check=True,
    )
    names = sorted(set(result.stdout.decode().rstrip("\x00").split("\x00")) - {""})
    errors = []
    for name in names:
        errors.extend(f"{name}: {reason}" for reason in file_errors(ROOT, name))
    errors.extend(metadata_errors(ROOT))
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        if "pull_request_target:" in path.read_text():
            errors.append(f"{path.name}: privileged PR trigger")
        for value in re.findall(r"\buses:\s*(\S+)", path.read_text()):
            if not value.startswith("./") and not re.fullmatch(r"[^@]+@[0-9a-f]{40}", value):
                errors.append(f"{path.name}: action is not pinned to a commit")
    print(json.dumps({"passed": not errors, "files_checked": len(names), "errors": errors}, indent=2))
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
