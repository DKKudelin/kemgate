#!/usr/bin/env python3
"""Verify the exported runtime against its file provenance manifest without starting it."""

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls

MANIFEST_PATH = "usr/share/kemgate/runtime-files.json"
SOURCE_FILES = ("Dockerfile", "sources.lock.json", "tools/build_rootfs.py", "tools/runtime_check.py",
                "tools/audit_image.py", "tools/install_audit_tools.py")
OPTIONAL_SOURCE_FILES = ("integrations/pkcs11/Dockerfile", "tools/pkcs11_rootfs.py")
FORBIDDEN = {"sh", "bash", "dash", "apt", "apt-get", "dpkg", "mount", "nsenter",
             "perl", "python3", "sqlite3", "curl", "wget"}


def validate(files, elf_files, manifest):
    errors = []
    for path in files:
        if path.split("/")[-1] in FORBIDDEN:
            errors.append("Unexpected runtime utility: " + path)
    for path, entry in manifest.get("files", {}).items():
        if files.get(path.lstrip("/")) != entry["sha256"]:
            errors.append("Missing or modified manifested file: " + path)
    for path in elf_files:
        if "/" + path not in manifest.get("files", {}):
            errors.append("ELF file without provenance: " + path)
    if not {"usr/sbin/nginx", "opt/pqtls/bin/openssl"}.issubset(elf_files):
        errors.append("Required runtime executable missing")
    if not manifest.get("packages"):
        errors.append("Package provenance is missing")
    return errors


def inspect(image):
    name = "kemgate-inspect-" + uuid.uuid4().hex[:12]
    identity = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image], text=True,
    ).strip()
    report = {"version": pqtls.VERSION, "image": image, "image_id": identity, "passed": False}
    report["tested_sources"] = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in SOURCE_FILES}
    try:
        subprocess.run(["docker", "create", "--name", name, "--network", "none", identity],
                       check=True, capture_output=True, timeout=30)
        export = subprocess.Popen(["docker", "export", name], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        files, elf_files, manifest, file_bytes = {}, set(), None, 0
        try:
            with tarfile.open(fileobj=export.stdout, mode="r|*") as archive:
                for entry in archive:
                    if not entry.isfile():
                        continue
                    file_bytes += entry.size
                    stream = archive.extractfile(entry)
                    prefix = stream.read(4)
                    digest = hashlib.sha256(prefix)
                    payload = bytearray(prefix) if entry.name == MANIFEST_PATH else None
                    while block := stream.read(1024 * 1024):
                        digest.update(block)
                        if payload is not None:
                            payload.extend(block)
                    files[entry.name] = digest.hexdigest()
                    if prefix == b"\x7fELF":
                        elf_files.add(entry.name)
                    if payload is not None:
                        manifest = json.loads(payload)
            if export.wait(timeout=30):
                raise RuntimeError("Docker export failed")
        finally:
            if export.poll() is None:
                export.kill()
                export.wait(timeout=10)
            export.stdout.close()
            export.stderr.close()
        if manifest is None:
            raise RuntimeError("The runtime provenance manifest is missing")
        if manifest.get("optional_provider"):
            report["tested_sources"].update({name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                              for name in OPTIONAL_SOURCE_FILES})
        errors = validate(files, elf_files, manifest)
        report.update({"passed": not errors, "errors": errors, "manifest": manifest,
                       "regular_files": len(files), "regular_file_bytes": file_bytes,
                       "elf_files": sorted(elf_files)})
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        cleanup = subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20)
        report["cleanup_ok"] = cleanup.returncode == 0
        report["passed"] = report["passed"] and report["cleanup_ok"]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/runtime.json")
    args = parser.parse_args()
    result = inspect(args.image)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: value for key, value in result.items() if key != "manifest"}, indent=2))
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
