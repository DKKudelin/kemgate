#!/usr/bin/env python3
"""Record an image inventory and unfiltered OS scan, checking scanner coverage."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls
from runtime_check import inspect


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def coverage(runtime, scan, sbom):
    expected = {name.split(":")[0] for name in runtime["manifest"]["packages"]}
    observed = {pkg["Name"].split(":")[0] for result in scan.get("Results", [])
                for pkg in result.get("Packages", []) if result.get("Class") == "os-pkgs"}
    missing = expected - observed
    version = runtime["manifest"]["source_built_openssl"]
    source_openssl = any(component.get("name") == "openssl" and component.get("version") == version
                         for component in sbom.get("components", []))
    if missing or not source_openssl:
        raise ValueError(f"Incomplete scanner inventory: missing packages={sorted(missing)}, "
                         f"source-built OpenSSL detected={source_openssl}")
    result = {"debian_package_subsets": sorted(expected), "source_built_openssl_detected": True,
              "scope": "OS scan covers Debian file subsets; source-built OpenSSL recorded in SBOM and reviewed separately"}
    if runtime["manifest"].get("optional_provider"):
        result["optional_provider"] = {**runtime["manifest"]["optional_provider"],
                                      "scope": "Source pin and ELF provenance; OS scan does not assess this custom-built provider"}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--output", type=Path, default=ROOT / "reports")
    parser.add_argument("--syft", default="syft")
    parser.add_argument("--trivy", default="trivy")
    parser.add_argument("--trivy-cache", type=Path, default=Path.home() / ".cache/trivy")
    parser.add_argument("--skip-db-update", action="store_true", help="Use a previously downloaded DB; timestamp is recorded")
    parser.add_argument("--fail-on", default="", help="Comma-separated OS finding severities that fail the check")
    args = parser.parse_args()
    fail_on = set(args.fail_on.upper().split(",")) - {""}
    if not fail_on <= {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        parser.error("--fail-on contains an unknown severity")
    args.output.mkdir(parents=True, exist_ok=True)
    runtime = inspect(args.image)
    (args.output / "runtime.json").write_text(json.dumps(runtime, indent=2) + "\n")
    if not runtime["passed"]:
        raise SystemExit("Runtime provenance check failed")
    image = runtime["image_id"]
    sbom_path = args.output / "sbom.cdx.json"
    scan_path = args.output / "os-vulnerabilities.json"
    subprocess.run([args.syft, "scan", "docker:" + image, "--quiet",
                    "--output", "cyclonedx-json=" + str(sbom_path)], check=True, timeout=180)
    scan_command = [args.trivy, "image", "--cache-dir", str(args.trivy_cache), "--pkg-types", "os",
                    "--scanners", "vuln", "--format", "json", "--output", str(scan_path),
                    "--ignorefile", "", "--no-progress", "--disable-telemetry", "--timeout", "5m"]
    if args.skip_db_update:
        scan_command.append("--skip-db-update")
    subprocess.run(scan_command + [image], check=True, timeout=330)
    scan = json.loads(scan_path.read_text())
    if scan.get("Metadata", {}).get("ImageID") != image:
        raise SystemExit("The scanner observed a different image")
    checked = coverage(runtime, scan, json.loads(sbom_path.read_text()))
    findings = [item for result in scan.get("Results", []) for item in result.get("Vulnerabilities") or []]
    database = json.loads((args.trivy_cache / "db/metadata.json").read_text())
    report = {
        "checked_at": datetime.now(timezone.utc).isoformat(), "version": pqtls.VERSION,
        "runtime_image": args.image, "inspected_image_id": image, "scanned_image_id": image,
        "tools": {"syft": subprocess.check_output([args.syft, "--version"], text=True).strip(),
                  "trivy": subprocess.check_output([args.trivy, "--version"], text=True).splitlines()[0]},
        "database": database, "coverage": checked,
        "finding_entries": len(findings), "findings_by_severity": dict(Counter(x["Severity"] for x in findings)),
        "fixable_entries": sum(bool(x.get("FixedVersion")) for x in findings),
        "unique_high_or_critical_ids": sorted({x["VulnerabilityID"] for x in findings
                                               if x["Severity"] in {"HIGH", "CRITICAL"}}),
        "files": {name: sha(args.output / name) for name in
                  ("runtime.json", "sbom.cdx.json", "os-vulnerabilities.json")},
        "production_approval": False,
    }
    (args.output / "audit.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "files"}, indent=2))
    failed = fail_on & {x["Severity"] for x in findings}
    if failed and os.environ.get("GITHUB_ACTIONS") == "true":
        print("::error title=OS vulnerability gate::Blocked severities: " + ", ".join(sorted(failed)))
    return 2 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        message = str(exc)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print("::error title=Image audit failed::" + escaped)
        raise
