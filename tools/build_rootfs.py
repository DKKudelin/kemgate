#!/usr/bin/env python3
"""Assemble a file-allowlisted runtime inside the trusted Debian build stage."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def dependencies(output):
    if "not found" in output:
        raise ValueError("An ELF dependency was not resolved")
    return set(re.findall(r"(?:=>\s+|^\s*)(/[^\s]+)", output, re.MULTILINE))


def package_files():
    """Resolve usr-merged aliases to the package owning their actual content."""
    result = {}
    names = command("dpkg-query", "-W", "-f=${binary:Package}\n").splitlines()
    for name in names:
        for value in command("dpkg-query", "-L", name).splitlines():
            path = Path(value)
            if path.is_file():
                result.setdefault(str(path.resolve()), name)
    return result


def assemble(destination):
    root = Path(destination)
    if root.exists():
        raise ValueError("Runtime output directory must not already exist")
    root.mkdir(parents=True)
    source_openssl = command("/opt/pqtls/bin/openssl", "version").split()[1]
    owners = package_files()
    files = {}
    packages = set()

    def copy(value, *, owner=None):
        source = Path(value)
        if not source.is_absolute() or not source.is_file():
            raise ValueError(f"Not an absolute source file: {value}")
        source_owner = owner or owners.get(str(source.resolve()))
        if source_owner is None and not str(source).startswith("/opt/pqtls/"):
            raise ValueError(f"No package provenance for runtime file: {source}")
        target = root / str(source).lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(source.stat().st_mode & 0o777 & ~0o6000)
        files[str(source)] = {
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "source_path": str(source.resolve()),
            "source_package": source_owner or "openssl-source-" + source_openssl,
        }
        if source_owner:
            packages.add(source_owner)

    selected = {"/usr/sbin/nginx", "/opt/pqtls/bin/openssl"}
    for binary in tuple(selected):
        selected.update(dependencies(command("ldd", binary)))
    for value in sorted(selected):
        copy(value)
    for value in ("/etc/ssl/openssl.cnf", "/etc/ssl/certs/ca-certificates.crt",
                  "/etc/nginx/mime.types", "/usr/lib/os-release", "/etc/debian_version"):
        copy(value, owner="ca-certificates" if value.endswith("ca-certificates.crt") else None)
    # Debian copyright files reference these complete license texts.
    for path in sorted(Path("/usr/share/common-licenses").iterdir()):
        if path.is_file():
            copy(path)

    # Keep package/version and copyright metadata for the copied file subsets.
    # These are not complete Debian package installations; no dpkg binary exists.
    package_records = {}
    for package in sorted(packages):
        status = command("dpkg-query", "-s", package) + "\n"
        target = root / "var/lib/dpkg/status.d" / package
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(status)
        package_records[package] = {
            "version": command("dpkg-query", "-W", "-f=${Version}", package),
            "source": command("dpkg-query", "-W", "-f=${source:Package}", package),
            "scope": "Only files listed in this manifest and their copyright notices",
        }
        copyright_path = Path("/usr/share/doc") / package.split(":")[0] / "copyright"
        if copyright_path.is_file():
            copy(copyright_path, owner=package)

    generated = {
        "etc/passwd": "kemgate:x:10001:10001:KEMGate:/nonexistent:/nonexistent\n",
        "etc/group": "kemgate:x:10001:\n",
        "etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files dns\n",
    }
    for name, value in generated.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    (root / "tmp").mkdir(mode=0o1777)
    (root / "tmp").chmod(0o1777)
    manifest = {
        "format": 1,
        "policy": "Nginx and OpenSSL ELF dependency closure plus CA/configuration data; no shell or package manager",
        "debian_metadata_scope": "Package versions refer to the copied file subsets, not complete installed packages",
        "packages": package_records,
        "files": files,
        "generated_files": sorted(generated),
        "source_built_openssl": source_openssl,
    }
    path = root / "usr/share/kemgate/runtime-files.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"files": len(files), "debian_package_subsets": sorted(packages)}))


if __name__ == "__main__":
    assemble(sys.argv[1])
