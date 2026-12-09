# Third-party components

KEMGate's original source and documentation use Apache-2.0. This does not
relicense independently distributed components or the operating system image.

| Component | Purpose | License / notices | Pin |
|---|---|---|---|
| Nginx | Gateway and origin fixture | BSD-2-Clause-style [upstream text](third_party/NGINX-LICENSE) | Image digest in sources.lock.json |
| OpenSSL | TLS and cryptographic primitives | [Apache-2.0 upstream text](third_party/OPENSSL-LICENSE) | Source archive SHA-256 in sources.lock.json |
| Go standard library | Optional compiled load and certificate-health clients | [BSD license](third_party/GO-LICENSE), [patent grant](third_party/GO-PATENTS) | Minimum Go 1.26.12 |
| Python | Host-side CLI and tooling | Host installation; Python Software Foundation license | Python 3.11+ |
| Playwright CLI and engines | Optional browser experiments | Separately downloaded upstream packages and their bundled notices | @playwright/cli@0.1.25 |
| Debian base and packages | Runtime and build environment | Multiple per-package licenses | OCI base digest; builder apt packages are not snapshot-pinned |

The runtime image includes project, Nginx, and OpenSSL notices in
`/usr/share/licenses/kemgate/`. Existing distribution notices remain under
`/usr/share/doc/` for the file subsets retained in the scratch runtime.
The runtime manifest identifies their original package versions and source paths.
Source URLs are in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
The offline bundle includes notices for both optional Go binaries.

This inventory identifies the directly integrated components. It is not a full
transitive OS package inventory or legal compatibility opinion. An image release
requires retaining the upstream notices and the licenses for its actual package set.
