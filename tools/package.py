#!/usr/bin/env python3
"""Create an allowlisted offline prototype bundle without test keys or runtime state."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls  # noqa: E402
from runtime_check import SOURCE_FILES as RUNTIME_SOURCE_FILES, OPTIONAL_SOURCE_FILES
from certificates import SOURCE_FILES as ROTATION_SOURCE_FILES
from pilot_lab import SOURCES as PILOT_SOURCE_FILES

FILES = [
    "README.md", "README.ru.md", "SPEC.md", "Dockerfile", ".dockerignore", ".gitignore", "Makefile",
    "LICENSE", "NOTICE", "THIRD_PARTY.md", "SECURITY.md", "CONTRIBUTING.md", "ROADMAP.md", "CHANGELOG.md",
    ".go-version", "tools/loadclient/go.mod", "tools/check_publication.py",
    "tools/build_rootfs.py", "tools/runtime_check.py", "tools/audit_image.py", "tools/install_audit_tools.py",
    "tests/test_runtime.py",
    "tools/browser-trust-check.js", "reports/reference/runtime.json", "reports/runtime.json",
    "tools/certificates.py", "tools/rotation_lab.py", "tests/test_certificates.py",
    "tools/loadclient/cmd/healthcheck/main.go", "tools/loadclient/cmd/healthcheck/main_test.go",
    "bin/pqtls-healthcheck", "docs/CERTIFICATES.md", "reports/rotation.json", "reports/reference/rotation.json",
    "tools/credential_adapters.py", "tools/authority_fixture.py", "tests/test_credentials.py", "docs/CREDENTIALS.md",
    "tools/pkcs11.py", "tools/pkcs11_rootfs.py", "tools/cryptopro.py", "tools/operations.py", "tools/pilot_lab.py",
    "tests/test_pkcs11.py", "tests/test_pilot.py", "integrations/pkcs11/Dockerfile",
    "examples/pilot.json", "examples/pkcs11-profile.json", "integrations/prometheus/kemgate.rules.yml",
    "docs/PKCS11.md", "docs/CRYPTOPRO.md", "docs/PILOT.md", "docs/RENEWAL.md", "reports/reference/pilot.json",
    "reports/reference/pkcs11/audit.json", "reports/reference/pkcs11/runtime.json",
    "reports/reference/pkcs11/sbom.cdx.json", "reports/reference/pkcs11/os-vulnerabilities.json",
    "docs/IMAGE-MINIMIZATION.md",
    "docs/ARCHITECTURE.md", "docs/OPERATIONS.md", "docs/DEPENDENCIES.md", "docs/RELEASING.md",
    "reports/reference/README.md", "reports/reference/lab.json", "reports/reference/benchmark.json",
    "reports/reference/browsers.json",
    "reports/image-audit.md", "reports/reference/sbom.cdx.json",
    "reports/reference/os-vulnerabilities.json", "reports/reference/audit.json",
    "reports/reference/host-environment.json",
    "reports/reference/benchmark-interruption.json",
    "sources.lock.json", "pqtls.py", "tools/lab.py", "tools/package.py",
    "tests/test_security.py", "examples/compat.conf", "examples/strict.conf",
    "tests/test_experiments.py", "tests/test_publication.py", "tools/fixture.py", "tools/experiments.py",
    "tools/browser-check.js", "tools/loadclient/main.go", "tools/loadclient/main_test.go",
    "bin/pqtls-loadclient", "reports/lab.json", "reports/benchmark.json", "reports/benchmark.md",
    "reports/browsers.json", "reports/browsers.md", "third_party/GO-LICENSE", "third_party/GO-PATENTS",
    "third_party/OPENSSL-LICENSE", "third_party/NGINX-LICENSE",
]


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--include-image", action="store_true")
    parser.add_argument("--include-pkcs11-image", action="store_true")
    parser.add_argument("--pkcs11-image", default="pq-tls:" + pqtls.VERSION + "-pkcs11")
    args = parser.parse_args()
    evidence_path = ROOT / "reports/lab.json"
    evidence = json.loads(evidence_path.read_text())
    if not evidence.get("passed") or not evidence.get("cleanup_ok"):
        raise SystemExit("A successful lab report is required before packaging")
    tested_sources = evidence.get("tested_sources", {})
    required = {"pqtls.py", "tools/lab.py", "tests/test_security.py", "Dockerfile", "sources.lock.json",
                "tools/build_rootfs.py", "tests/test_runtime.py"}
    if set(tested_sources) != required or any(sha256(ROOT / name) != digest
                                              for name, digest in tested_sources.items()):
        raise SystemExit("The implementation changed since the lab report; rerun the lab")
    image = json.loads(subprocess.check_output(["docker", "image", "inspect", args.image], text=True))[0]
    if image["Id"] != evidence.get("image_id"):
        raise SystemExit("The current image differs from the image tested in the lab")
    pilot = json.loads((ROOT / "reports/reference/pilot.json").read_text())
    if (not pilot.get("passed") or not pilot.get("cleanup_ok") or pilot.get("scope") != "all"
            or pilot.get("images", {}).get("reference") != image["Id"]
            or pilot.get("health_client_sha256") != sha256(ROOT / "bin/pqtls-healthcheck")
            or set(pilot.get("tested_sources", {})) != set(PILOT_SOURCE_FILES)
            or any(sha256(ROOT / name) != digest for name, digest in pilot.get("tested_sources", {}).items())):
        raise SystemExit("A successful current provider/pilot lab is required")
    provider_id = pilot["images"]["pkcs11"]
    provider_audit = json.loads((ROOT / "reports/reference/pkcs11/audit.json").read_text())
    provider_runtime = json.loads((ROOT / "reports/reference/pkcs11/runtime.json").read_text())
    if (provider_audit.get("inspected_image_id") != provider_id or provider_runtime.get("image_id") != provider_id
            or not provider_runtime.get("passed") or not provider_runtime.get("cleanup_ok")
            or set(provider_runtime.get("tested_sources", {})) != set(RUNTIME_SOURCE_FILES + OPTIONAL_SOURCE_FILES)
            or any(sha256(ROOT / name) != digest for name, digest in provider_runtime.get("tested_sources", {}).items())
            or set(provider_audit.get("files", {})) != {"sbom.cdx.json", "os-vulnerabilities.json", "runtime.json"}
            or any(sha256(ROOT / "reports/reference/pkcs11" / name) != digest
                   for name, digest in provider_audit.get("files", {}).items())):
        raise SystemExit("A successful current optional provider image audit is required")
    rotation = json.loads((ROOT / "reports/rotation.json").read_text())
    if (not rotation.get("passed") or not rotation.get("cleanup_ok")
            or rotation.get("image_id") != image["Id"]
            or rotation.get("client_sha256") != sha256(ROOT / "bin/pqtls-healthcheck")
            or set(rotation.get("tested_sources", {})) != set(ROTATION_SOURCE_FILES)
            or any(sha256(ROOT / name) != digest for name, digest in rotation.get("tested_sources", {}).items())):
        raise SystemExit("A successful rotation lab for the current sources, health client and image is required")
    audit = json.loads((ROOT / "reports/reference/audit.json").read_text())
    if (audit.get("inspected_image_id") != image["Id"]
            or set(audit.get("files", {})) != {"sbom.cdx.json", "os-vulnerabilities.json", "runtime.json"}):
        raise SystemExit("The image audit is for a different runtime; regenerate it")
    if any(sha256(ROOT / "reports/reference" / name) != digest
           for name, digest in audit.get("files", {}).items()):
        raise SystemExit("The image audit files changed after the recorded scan")
    runtime = json.loads((ROOT / "reports/reference/runtime.json").read_text())
    if (not runtime.get("passed") or not runtime.get("cleanup_ok")
            or runtime.get("image_id") != image["Id"]
            or set(runtime.get("tested_sources", {})) != set(RUNTIME_SOURCE_FILES)
            or any(sha256(ROOT / name) != digest for name, digest in runtime["tested_sources"].items())):
        raise SystemExit("Runtime provenance evidence is stale; rerun the image audit")
    experiment_sources = {"pqtls.py", "Dockerfile", "sources.lock.json", "tools/lab.py", "tools/fixture.py",
                          "tools/experiments.py", "tools/browser-check.js", "tools/loadclient/main.go",
                          "tools/loadclient/go.mod", ".go-version", "tools/build_rootfs.py",
                          "tools/browser-trust-check.js"}
    for kind in ("benchmark", "browsers"):
        measured = json.loads((ROOT / f"reports/{kind}.json").read_text())
        if not measured.get("passed") or not measured.get("cleanup_ok") or measured.get("image_id") != image["Id"]:
            raise SystemExit(f"A successful {kind} report for the same image is required")
        sources = measured.get("tested_sources", {})
        if set(sources) != experiment_sources or any(sha256(ROOT / name) != digest for name, digest in sources.items()):
            raise SystemExit(f"Source changed since {kind}; rerun the experiment")
        if kind == "benchmark":
            if measured.get("driver_sha256") != sha256(ROOT / "bin/pqtls-loadclient"):
                raise SystemExit("The benchmark executable changed since measurement")
            cases = measured.get("cases", [])
            if len(cases) < 36 or any(not case.get("passed") or case.get("successful_requests", 0) < 200 for case in cases):
                raise SystemExit("Packaging requires at least 36 successful benchmark runs with 200+ requests each")
        elif not (measured.get("trusted_browser", {}).get("evidence_consistent")
                  and measured["trusted_browser"].get("ignore_https_errors") is False):
            raise SystemExit("Packaging requires Firefox certificate trust evidence without verification exceptions")
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output.resolve() / f"pq-tls-{pqtls.VERSION}-prototype.tar.gz"
    if archive.exists() or archive.with_name(archive.name + ".sha256").exists():
        raise SystemExit("Refusing to overwrite an existing versioned bundle or checksum")
    if archive.exists():
        raise SystemExit(f"Refusing to overwrite {archive}; choose another output directory")
    with tempfile.TemporaryDirectory(prefix="pqtls-package-", dir=args.output) as temp:
        bundle = Path(temp) / f"pq-tls-{pqtls.VERSION}"
        bundle.mkdir()
        for name in FILES:
            source = ROOT / name
            if not source.is_file() or source.is_symlink():
                raise SystemExit(f"Missing or unsafe source file: {name}")
            target = bundle / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o755 if name.startswith("bin/") else 0o644)
        if args.include_image:
            subprocess.run(["docker", "image", "save", "--output", str(bundle / "image.tar"), args.image],
                           check=True, timeout=180)
        if args.include_pkcs11_image:
            actual_provider = json.loads(subprocess.check_output(["docker", "image", "inspect", args.pkcs11_image], text=True))[0]
            if actual_provider["Id"] != provider_id:
                raise SystemExit("The named optional provider image differs from tested evidence")
            subprocess.run(["docker", "image", "save", "--output", str(bundle / "pkcs11-image.tar"), args.pkcs11_image],
                           check=True, timeout=180)
        manifest = {
            "version": pqtls.VERSION, "kind": "prototype", "signed": False,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "image": args.image, "image_id": image["Id"],
            "platform": image["Os"] + "/" + image["Architecture"],
            "offline_runtime_included": args.include_image,
            "offline_pkcs11_runtime_included": args.include_pkcs11_image,
            "pkcs11_image_id": provider_id,
            "pkcs11_image": args.pkcs11_image,
            "files": {str(path.relative_to(bundle)): sha256(path)
                      for path in sorted(bundle.rglob("*")) if path.is_file()},
        }
        (bundle / "bundle-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        paths = sorted(path for path in bundle.rglob("*") if path.is_file())
        (bundle / "SHA256SUMS").write_text("".join(
            f"{sha256(path)}  {path.relative_to(bundle)}\n" for path in paths))
        with tarfile.open(archive, "x:gz", compresslevel=3) as handle:
            handle.add(bundle, arcname=bundle.name)
    digest = sha256(archive)
    archive.with_name(archive.name + ".sha256").write_text(f"{digest}  {archive.name}\n")
    print(json.dumps({"archive": str(archive), "bytes": archive.stat().st_size,
                      "sha256": digest, "signed": False}, indent=2))


if __name__ == "__main__":
    main()
