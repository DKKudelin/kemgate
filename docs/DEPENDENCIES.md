# Dependencies and update process

Review date: 2026-12-09. Pins describe the current reference build, not a
continuing claim that no vulnerabilities exist.

| Component | Current pin / requirement | Source and review point |
|---|---|---|
| Nginx | 1.30.8, OCI digest in sources.lock.json | [Downloads](https://nginx.org/en/download.html), [advisories](https://nginx.org/en/security_advisories.html) |
| OpenSSL | 3.5.10, archive SHA-256 | [Release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10), [3.5 advisories](https://www.openssl-library.org/news/vulnerabilities-3.5/) |
| Benchmark Go | Minimum 1.26.12; CI also checks 1.27.5 | [Release history](https://go.dev/doc/devel/release), [downloads](https://go.dev/dl/) |
| Python | 3.11+; CI 3.11/3.14 | Host/CI standard library only |
| Browser tooling | @playwright/cli@0.1.25 | [Upstream](https://github.com/microsoft/playwright-cli); engine packages installed separately |
| GitHub Actions | Full commit SHAs in .github/workflows/ci.yml | Official actions repositories; Dependabot proposes updates |

The original 0.2.0 load binary used Go 1.26.3. Go has since published security
fixes in that branch. The public preview raises the minimum to 1.26.12 and
requires rebuilding the binary and rerunning experiments. This toolchain is
used only by the optional benchmark; it is not the Nginx/OpenSSL runtime.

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
5. Run `make check`, rebuild the image/client, and run `make doctor` / `make lab`.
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

The base Debian/OpenSSL packages remain in the image alongside `/opt/pqtls`.
`dpkg-query` identifies distribution packages, while sources.lock.json identifies
the source-built OpenSSL. A full SBOM must include both; the source lock alone
is not an OS SBOM. The dated reference inventory and OS scan are published in reports/reference/.
Completeness of component coverage, per-CVE disposition, and signed provenance
remain release-supply-chain work on the roadmap.
