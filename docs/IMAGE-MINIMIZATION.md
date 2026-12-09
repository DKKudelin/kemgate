# Runtime minimization and finding disposition

The 0.3.1 [baseline audit](https://github.com/DKKudelin/kemgate/blob/64e649f7f979f8dc37d84f793f453ec5ad4d73ee/reports/image-audit.md)
recorded 46 High package/advisory entries across 11 distinct CVEs. Most affected
components were unused OS utilities or libraries outside the gateway's ELF
dependency closure. Version 0.4 copies a file allowlist into a scratch image.

## Evidence of removal

`tools/build_rootfs.py` selects the two executables and the libraries resolved
by `ldd`, plus explicit trust/configuration data. The final image's manifest
records file hashes and original package owners. Package/version and copyright
metadata are retained for the copied subsets. These are not full Debian package
installations and there is no shell or package manager.

`tools/runtime_check.py` exports the final filesystem without starting it,
checks the hashes and provenance of copied files, and rejects unexpected ELF
files and utility names. The image audit verifies that every retained package
appears in the OS scanner inventory and the custom OpenSSL appears in the SBOM.
A missing package inventory is a failure, not a clean scan.

| Previous High CVEs | Previous package group | 0.4 disposition |
|---|---|---|
| CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 | util-linux, mount, login, bsdutils and related libraries | None of their files are selected for the runtime |
| CVE-2026-54369 | libacl | Library not selected |
| CVE-2026-119373, CVE-2026-119374, CVE-2026-119379 | SQLite | Library and CLI not selected |
| CVE-2026-16742 | systemd/udev | Libraries/services not selected |
| CVE-2025-69720 | ncurses / infocmp | Libraries and utilities not selected |
| CVE-2026-9538 | perl-base / Archive::Tar | Interpreter and modules not selected |

This removes those components from this image; it does not patch their upstream
implementations or establish anything about another image or the container host.
Adding a dynamic module or another executable requires rebuilding its dependency
closure and repeating the checks.

## Remaining findings

The reference OS scan records 1 Medium, 15 Low, and 6 Unknown entries, with no
listed fixed versions. These are retained in the public raw report. Counts are
package/advisory entries, so one CVE can appear against several package subsets.

The Medium entry is [CVE-2026-95690](https://security-tracker.debian.org/tracker/CVE-2026-95690),
an OpenSSL DTLS fragment buffering issue. The upstream description confines it
to DTLS endpoints. The generated gateway serves TCP TLS and the fixed probe uses
TLS 1.2/1.3. We therefore assess this path as unreachable in that reference
configuration. This is a configuration-specific assessment, not an upstream fix:
using the bundled OpenSSL CLI for DTLS or expanding the product scope requires
revisiting it. No scanner finding is suppressed on this basis.

The glibc Low/Unknown findings still need complete per-CVE assessment. For
example, [CVE-2026-145112](https://security-tracker.debian.org/tracker/CVE-2026-145112)
concerns allocation-failure handling in the glibc regular-expression functions;
its package finding is kept. Version-only scanners do not prove reachability,
absence of embedded code, or safety of every possible operator configuration.

The current [audit](../reports/image-audit.md), [filesystem verification](../reports/reference/runtime.json),
and [SBOM](../reports/reference/sbom.cdx.json) provide the data behind these claims.
Independent security review and production acceptance remain open work.
