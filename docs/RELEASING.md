# Preparing an engineering preview

The source repository and an offline runtime bundle have different evidence
requirements. Publishing source does not establish production readiness.

## Source publication

Run the unit/Go checks, publication scan, runtime build, and TLS lab:

```bash
make check
make build
make doctor
make runtime-check
make lab
make bin/pqtls-healthcheck
sudo python3 tools/rotation_lab.py
make pkcs11-build
sudo python3 tools/pilot_lab.py
git diff --check
```

Review the staged paths and diff before pushing. Keep private keys, test CA
certificates, runtime directories, browser profiles, credentials, binaries,
Docker images, and archives out of Git. The publication check inspects both
tracked and non-ignored untracked candidates. Its pattern scan cannot prove
the absence of every possible secret.

Reference JSON reports may be copied into reports/reference/ after reviewing
their content. Do not manually edit a pass result or rewrite its tested-source
hashes. Summaries must state the environment and limits of the measurements.

Observe GitHub Actions on the pushed commit before describing CI as passing.
The repository maintainer should enable private vulnerability reporting and
configure branch protection/rulesets for review and required CI as appropriate.

## Offline bundle

With browser prerequisites installed and the patched Go toolchain selected:

```bash
make benchmark
make browsers
make package
```

Packaging requires successful TLS/rotation labs, browser, and at least 36 load runs with
200+ measured requests each, identical image IDs, matching tested-source hashes,
and the measured load/health binaries. Rotation evidence must match the current
tool, tests, client binary and runtime image. External-import evidence covers a
root-only client and an RSA PFX issuer chain. The bundle includes an explicit
file list plus notices; temporary keys and runtime state are excluded.

Version 0.7 also requires a complete current provider/pilot lab and a separate
optional-image audit with matching source/binary/image hashes. `make package`
includes both named runtime images; the build/test fixture and proprietary SDKs
are excluded. Loading `pkcs11-image.tar` supports a preprovisioned token pilot,
not offline token initialization or hardware/vendor acceptance.

The output is `dist/pq-tls-0.7.0-prototype.tar.gz` and an adjacent SHA-256 file.
Verify SHA256SUMS after extraction and check the archive for unexpected files.
The generated bundle is unsigned; a checksum from the same untrusted channel
does not authenticate its publisher. Do not label it a signed or audited release.

Maintain versioned historical artifacts; never silently replace an already
published archive with different bytes. Image signing, provenance, full SBOM,
and a current image vulnerability disposition are required future work before
a production-ready binary distribution.
