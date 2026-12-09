# Changelog

## 0.7.0 — Provider keys and managed pilot operations

- Add an optional source-pinned PKCS#11 provider image, operator profile, challenge
  verification and a handle-only version store; exercise nonextractable SoftHSM
  keys through actual hybrid TLS, renewal, key replacement and recovery.
- Add managed Linux pilot plan/install/start/check/stop, image-update journaling,
  verified rollback and interrupted-update recovery. Runtime replacement can interrupt service.
- Integrate approved Certbot lineages through constrained deploy hooks and renewal
  orchestration; add atomic expiry/endpoint metrics, alert rules and unit rendering.
- Add CryptoPro component diagnostics, a serial-based cpnginx configuration draft
  and authenticated vendor-client probe. Proprietary SDK/store driver and actual
  GOST interoperability remain stand-dependent; no GOST/PQ combination is claimed.
- Extend disposable CI labs and separate optional-image provenance/OS auditing.

## 0.6.0 — External credentials and crypto-adapter contracts

- Import externally issued PEM/DER certificates and keys, unordered PKCS#7 chains,
  encrypted keys and MAC-verified PKCS#12/PFX without putting passwords in argv/env.
- Assemble one verified issuer path, preserve explicit trust boundaries and remove
  a bundled self-signed root from the served chain without trusting it implicitly.
- Add public-only inspection, capability reporting, credential/runtime interfaces
  and non-exportable key references. Vendor GOST/CryptoPro/HSM/OS-store drivers
  remain explicit integrations, not implemented compatibility claims.
- Require explicit legacy-PFX decoding, reject missing MAC/extra keys/trailing DER,
  and retain recovery compatibility with reference 0.5 journals and PEM trust bytes.
- Test an external root/issuing CA/RSA PFX through real hybrid TLS with root-only
  client trust, plus wrong-password and missing-intermediate controls.

## 0.5.0 — Certificate rotation and recovery

- Validate frontend certificate/key matching, DNS identity, chain, server purpose,
  current validity and the required remaining lifetime before installation.
- Keep restricted versioned certificate pairs behind an atomic directory symlink,
  with a per-store lock and durable pending-transaction marker.
- Check the reference Nginx mount/launch topology, test configuration, gracefully
  reload, and confirm the exact leaf fingerprint, verified hybrid TLS and healthy
  HTTP on fresh connections. Repeated installation of the active pair is a healthy no-op.
- Restore and verify the previous pair after a failed reload or health check;
  retain unresolved transactions for explicit recovery after interruption.
- Exercise active requests, fresh-connection sampling, invalid candidates,
  real Nginx/HTTP failure injection and recovery in a disposable CI lab.

## 0.4.0 — Minimal runtime and authenticated browser checks

- Assemble a scratch runtime from Nginx/OpenSSL's ELF dependency closure, CA data,
  and explicit configuration files, preserving file hashes, package provenance, and notices.
- Independently verify the exported image and reject untracked ELF/utility files.
- Add reproducible Syft/Trivy auditing with inventory coverage checks and a CI
  gate for High/Critical OS findings. Keep all findings visible in the report.
- Add isolated Firefox private-CA validation with certificate verification enabled,
  including rejection of an unknown issuer and a wrong certificate hostname.
- Bind the new build and browser test sources into recorded release evidence.

## 0.3.1 — Consistent loopback policy

- Define the plain HTTP allowlist explicitly as IPv4 127.0.0.0/8 and IPv6 ::1.
  This preserves rejection of IPv4-mapped IPv6 across Python patch releases
  with different ipaddress.is_loopback classifications.
- Retain Python CI failure details in check annotations for public diagnostics.

## 0.3.0 — Public engineering preview

- Adopt KEMGate branding and Apache-2.0 licensing, with upstream license notices.
- Add public onboarding, architecture/operations/dependency guides, contribution
  and security policies, and a prioritized roadmap.
- Add commit-pinned, read-only GitHub CI and checks for publishable source files.
- Require patched Go 1.26.12 or newer for the optional load client.
- Apply available distribution updates during the runtime build and remove
  unused curl/XML/XSLT/njs/image-filter components and their orphan dependencies.
- Anchor parsed OpenSSL diagnostic fields to their own lines and reject IPv6
  zone identifiers; add regression tests.
- Pin the lab to the image ID inspected at startup and include Go module metadata
  in recorded experiment source hashes.

## 0.2.0 — Local prototype

Added bounded Go load generation, frontend/backend evidence, browser
compatibility experiments, resource accounting, and offline packaging guards.

## 0.1.0 — Local prototype

Introduced the gateway renderer, authenticated PQ TLS probe, pinned
Nginx/OpenSSL runtime, compatibility profiles, and disposable integration lab.
