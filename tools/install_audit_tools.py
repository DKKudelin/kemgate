#!/usr/bin/env python3
"""Install the checksum-pinned Linux/amd64 audit tools into a task-local directory."""

import argparse
import hashlib
import io
import json
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = {"syft": "https://github.com/anchore/syft/releases/download/",
            "trivy": "https://github.com/aquasecurity/trivy/releases/download/"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=ROOT / ".runtime/audit-tools")
    args = parser.parse_args()
    pins = json.loads((ROOT / "sources.lock.json").read_text())["audit_tools_linux_amd64"]
    args.directory.mkdir(parents=True, exist_ok=True)
    for name in ("syft", "trivy"):
        pin = pins[name]
        if not pin["url"].startswith(UPSTREAM[name]):
            raise SystemExit("Audit tool source is outside the expected upstream repository")
        with urllib.request.urlopen(pin["url"], timeout=90) as response:
            payload = response.read()
        if hashlib.sha256(payload).hexdigest() != pin["sha256"]:
            raise SystemExit("Audit tool archive checksum mismatch: " + name)
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            member = archive.getmember(name)
            if not member.isfile():
                raise SystemExit("Audit executable is not a regular file")
            data = archive.extractfile(member).read()
        destination = args.directory / name
        destination.write_bytes(data)
        destination.chmod(0o755)
        print(f"Installed {name} {pin['version']} with verified archive checksum")


if __name__ == "__main__":
    main()
