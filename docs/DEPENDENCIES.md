# Dependencies and update process

Review date: 2026-12-09. Pins describe the current reference build, not a
continuing claim that no vulnerabilities exist.

| Component | Current pin / requirement | Source and review point |
|---|---|---|
| Nginx | 1.30.8, OCI digest in sources.lock.json | [Downloads](https://nginx.org/en/download.html), [advisories](https://nginx.org/en/security_advisories.html) |
| OpenSSL | 3.5.10, archive SHA-256 | [Release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10), [3.5 advisories](https://www.openssl-library.org/news/vulnerabilities-3.5/) |
| Go clients | Minimum 1.26.12; CI also checks 1.27.5 | [Release history](https://go.dev/doc/devel/release), [downloads](https://go.dev/dl/) |
| Python | 3.11+; CI 3.11/3.14 | Host/CI standard library only |
| Host OpenSSL | Maintained OpenSSL 3.x | Credential conversion/validation; optional legacy PFX decoding needs the host legacy provider |
| Browser tooling | @playwright/cli@0.1.25 | [Upstream](https://github.com/microsoft/playwright-cli); engine packages installed separately |
| GitHub Actions | Full commit SHAs in .github/workflows/ci.yml | Official actions repositories; Dependabot proposes updates |

The original 0.2.0 load binary used Go 1.26.3. Go has since published security
fixes in that branch. The public preview raises the minimum to 1.26.12 and
requires rebuilding the binary and rerunning experiments. This toolchain is
used by the optional benchmark and certificate health checker; it is not the
Nginx/OpenSSL runtime. The health checker uses verified Go TLS state to bind
the served leaf fingerprint, hybrid group and HTTP status to one connection.

Nginx/OpenSSL upstream version/advisory review did not identify a newer stable
1.30.x / 3.5.x patch at the review date. This is a version/advisory review,
separate from the completed [reference image OS-package scan](../reports/image-audit.md),
which records unresolved findings.

## Update steps

1. Review the upstream advisory/release and the actual affected code path.
2. Obtain the source hash or OCI digest from the official upstream distribution.
3. Update Dockerfile and sources.lock.json together. For Go, also update
   .go-version, tools/loadclient/go.mod, the CI matrix, and documentation.
4. Preserve changed upstream license notices.
5. Run `make check`, rebuild the image/clients, and run `make doctor`, `make lab`
   and the certificate rotation lab.
6. Rerun browser/load experiments before issuing new performance/compatibility
   claims or packaging. Reports bind the tested source hashes and image ID.
7. Review the complete image package inventory and current scanner findings
   before distributing an image. Document fixed, mitigated, and unresolved findings.

Dependabot covers Actions and the Docker base. Its proposed Docker update can
fail the lock consistency check until sources.lock.json is updated in the same PR.
It does not automatically maintain the OpenSSL source archive or optional browser
engine packages. These require explicit review.

## Reproducibility limits

The base image digest and OpenSSL source archive are pinned. The runtime build
applies currently available distribution upgrades and removes unused curl,
XML/XSLT, njs, and image-filter modules and their orphan dependencies. Apt packages
come from signed repositories and are not snapshot-pinned. Browser engine
installation has separate state. Byte-for-byte reproducible builds are not claimed.

The final scratch image contains a file subset from nine Debian packages and
the source-built OpenSSL. Its sparse dpkg status metadata describes provenance
for those files, not complete package installations. The Debian OpenSSL package
contributes configuration and copyright data; its executables/libraries are not
copied. The custom OpenSSL is independently detected in the CycloneDX inventory.
`make runtime-check` verifies actual file bytes and provenance; `audit_image.py`
rejects an OS scan that omits an expected package or an SBOM missing the custom
OpenSSL. The dated inventory and scan are published in reports/reference/.
Completeness of component coverage, per-CVE disposition, and signed provenance
remain release-supply-chain work on the roadmap.

## Reproduce the reference audit

The optional Syft/Trivy Linux/amd64 archives are checksum-pinned in sources.lock.json.
They are host/CI audit tools, outside the gateway runtime and offline bundle:

```bash
python3 tools/install_audit_tools.py
python3 tools/audit_image.py --image pq-tls:0.6.0 \
  --syft .runtime/audit-tools/syft --trivy .runtime/audit-tools/trivy \
  --trivy-cache .runtime/trivy-cache --fail-on HIGH,CRITICAL
```

The report records the scanner DB timestamp and does not suppress findings.
CI runs the same OS vulnerability gate after the actual TLS lab. This gate is
not a complete analysis of source-built software or a substitute for reviewing
OpenSSL/Nginx upstream advisories and application-specific reachability.

## Optional pilot integrations in 0.7

The optional PKCS#11 image adds source-pinned
[pkcs11-provider 1.3.0](https://github.com/openssl-projects/pkcs11-provider/releases/tag/v1.3.0)
and the signed Debian SoftHSM2 software-token package. Its combined runtime
manifest records all added ELF files and package subsets; it has a separate
inventory/OS audit. Custom provider source is identified by version/archive
hash and ELF provenance; OS-package scanning does not assess that source-built
component. The SoftHSM-only configuration uses the documented shutdown workaround.
Upstream tests and actual hardware/vendor acceptance remain separate work.

Certbot is installed/maintained by the operator. KEMGate uses its CLI renewal and
deploy-hook interface, with no imported Certbot Python modules or embedded ACME
library. A local isolated no-lineage argument check used Certbot 2.9.0; this is
not a recommended version pin or a live-issuance test. Deploy a maintained client
and validate the chosen CA/challenge on the actual pilot. Prometheus rule files
and systemd units are templates for existing infrastructure, not bundled services.
CryptoPro components remain proprietary operator-provided dependencies; no SDK
or valid license was available for vendor interoperability testing.
