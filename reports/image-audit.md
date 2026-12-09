# Reference image dependency audit

Date: 2026-12-09. Runtime: `pq-tls:0.7.0`, Linux/amd64.
Image ID: `sha256:78f87712197d0e51b0e397b6399dd462bf15537100bcaa1ab464aa188d34c5f1`.

## Method and coverage

Syft 1.57.2 generated the [CycloneDX inventory](reference/sbom.cdx.json).
Trivy 0.77.0 scanned Debian OS-package metadata directly from the image,
using its database updated 2026-12-09 at 13:20 UTC. All severities are retained;
no ignore file or status suppression was used. [Audit metadata](reference/audit.json)
records timestamps, image identity, coverage checks, and file hashes.

The scratch runtime contains 71 regular files and 9 ELF files,
with 15,551,208 bytes in regular-file contents (excluding directories/tar overhead).
[Filesystem verification](reference/runtime.json) checks actual copied bytes and
provenance. Original package/version/copyright metadata is retained for the
copied subsets of nine Debian packages, not complete package installations.
The custom OpenSSL 3.5.10 is independently detected in the SBOM.

The audit fails if an expected package is absent from the scanner inventory
or the source-built OpenSSL is absent from the SBOM. The OS scan alone does
not provide complete coverage of source-built software. Upstream OpenSSL/Nginx
advisories and application-specific reachability still require review.

## Reproduction

```bash
python3 tools/install_audit_tools.py
python3 tools/audit_image.py --image pq-tls:0.7.0 \
  --syft .runtime/audit-tools/syft --trivy .runtime/audit-tools/trivy \
  --trivy-cache .runtime/trivy-cache --fail-on HIGH,CRITICAL
```

The Linux/amd64 audit-tool archives are SHA-256-pinned in sources.lock.json.
CI uses this same inventory/OS-scan gate after building and testing its own image.

## Changes from 0.3.1

The prior image retained a broad Debian runtime. Version 0.4 copies Nginx,
OpenSSL, their resolved ELF dependency closure, CA/configuration data, and
license/provenance metadata into scratch. Shell, package manager, interpreters,
optional Nginx modules, and unused OS libraries are absent.

| OS scan severity | 0.3.1 entries | 0.6.0 entries |
|---|---:|---:|
| Critical | 0 | 0 |
| High | 46 | 0 |
| Medium | 54 | 1 |
| Low | 67 | 15 |
| Unknown | 18 | 6 |

The 0.3.1 baseline used the earlier 07:28 UTC database snapshot on the same
date. The 0.6 refresh leaves the 0.4 finding counts unchanged; its runtime
filesystem is unchanged and the image version label is updated. Certificate
operations and the health binary remain host-side tooling, outside the image.

See the [component disposition](../docs/IMAGE-MINIMIZATION.md) for all 11 previous
High CVEs and the files/packages removed. This is component removal, not a patch
for those vulnerabilities on other systems or the container host.

## Remaining assessment

All 22 remaining entries are published in the
[raw OS scan](reference/os-vulnerabilities.json). None has a fixed version listed
in this database snapshot. Duplicate entries can refer to the same CVE against
different package subsets.

The Medium OpenSSL finding concerns DTLS and is assessed as unreachable in the
reference TCP-TLS gateway/probe configuration; the finding is retained. The
Low/Unknown glibc findings need further per-CVE assessment. A scan without
High findings does not prove complete safety, absence of embedded code, or
production readiness. Independent review, signed distribution, and production
acceptance remain open work.

## Optional PKCS#11 runtime in 0.7

The optional image has its own [audit metadata](reference/pkcs11/audit.json),
[filesystem verification](reference/pkcs11/runtime.json),
[SBOM](reference/pkcs11/sbom.cdx.json) and
[unfiltered OS findings](reference/pkcs11/os-vulnerabilities.json).
It contains 85 regular files, 14 ELF files and 21,618,183 regular-file bytes,
with provenance for 12 Debian package subsets. Its source-pinned custom provider
is pkcs11-provider 1.3.0; SoftHSM2 is a software-token test driver.

The dated optional-image OS scan found 0 Critical, 0 High, 13 Medium, 17 Low
and 6 Unknown entries, none carrying a fixed version in that database. These
extra findings must be assessed for an actual deployment. The standard image's
counts do not describe the optional image. OS scanning does not assess the
custom-built PKCS#11 provider's source; its version, archive hash and copied ELF
provenance are recorded separately. No production approval, hardware-HSM
acceptance or complete application vulnerability coverage is claimed.
