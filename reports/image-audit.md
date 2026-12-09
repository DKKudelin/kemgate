# Reference image dependency audit

Date: 2026-12-09. Runtime: `pq-tls:0.3.0`, Linux/amd64.
Image ID: `sha256:95cd72824b87d3647428b68e537f517e65c4314f28444b774665fa46bd359e99`.

## Method

Syft 1.57.2 generated the [CycloneDX inventory](reference/sbom.cdx.json).
It includes both the distribution OpenSSL and `/opt/pqtls` OpenSSL 3.5.10.
Trivy 0.77.0 scanned installed Debian OS packages directly from the image,
using the database updated 2026-12-09 at 07:28 UTC. All severities were included;
no findings were ignored. Raw data and file hashes are in
[audit.json](reference/audit.json) and [os-vulnerabilities.json](reference/os-vulnerabilities.json).

Reproduce with the named tool versions installed:

```bash
syft scan docker:pq-tls:0.3.0 --output cyclonedx-json=reports/sbom.cdx.json
trivy image --pkg-types os --scanners vuln --format json \
  --output reports/os-vulnerabilities.json pq-tls:0.3.0
```

The OS scan does not establish coverage of arbitrary source-built libraries.
The separate OpenSSL installation is recorded in the SBOM and reviewed against
upstream advisories. A Trivy scan of the third-party SBOM gave different coverage
and is not used for the counts below. The direct image scan is the reference.

## Remediation performed

The first direct scan of the unmodified distribution base reported 1 Critical
and 73 High package/advisory entries, including available fixes. The reference
build now applies available distribution upgrades, including libc and the
distribution OpenSSL 3.5.10. It removes unused curl, libxml2, libxslt, njs,
and image-filter modules plus orphaned dependencies.

The gateway/probe behavior was retested after this runtime change. Custom
Nginx configurations depending on the removed optional modules are outside
this reference runtime.

## Remaining findings

| Severity | Package/advisory entries |
|---|---:|
| Critical | 0 |
| High | 46 |
| Medium | 54 |
| Low | 67 |
| Unknown | 18 |

There are 11 unique High CVE identifiers; repeated entries affect multiple
binary packages from the same source package. None of the 185 remaining entries
has a fixed package version listed in this scan. This does not mean they are
safe, unreachable, false positives, or fully assessed.

High findings include util-linux components, libacl, SQLite, systemd/udev
libraries, ncurses, and perl-base. Per-CVE reachability/impact disposition
is unfinished. Running as a non-root user with no capabilities does not
replace that analysis. The image is **not approved for production** on the
strength of this report.

Next work is to assess the remaining findings, track distribution fixes, and
evaluate a smaller runtime without unnecessary OS utilities. Signed provenance
and an independent security review remain separate tasks. Rebuild and rescan
before any future image release; the findings are a dated snapshot.
