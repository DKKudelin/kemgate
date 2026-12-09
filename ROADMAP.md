# Roadmap

Items below are planned work, not implemented guarantees. The current public
milestone is a reproducible engineering preview of a PQ TLS migration toolkit.

## 0.3 — Public engineering preview

- [x] Apache-2.0 licensing and upstream notices.
- [x] English and Russian onboarding, deployment boundaries, contribution policy.
- [x] Pinned runtime source metadata and patched benchmark toolchain minimum.
- [x] Source publication checks and least-privilege GitHub CI definitions.
- [x] Authenticated frontend/backend TLS lab and browser/load experiment tooling.
- [x] Reference CycloneDX inventory and direct OS-package scan with published findings.
- [x] Observe the initial GitHub Actions run on the public repository.
- [ ] Enable the repository's private vulnerability reporting.

## Next — Pilot readiness

- [x] File-allowlisted runtime and independently verified ELF provenance.
- [x] Positive Firefox private-CA validation without verification exceptions,
  with unknown-issuer and wrong-hostname negative controls.
- [x] Reproducible image audit with scanner-coverage checks and a CI OS vulnerability gate.
- Public WebPKI, equivalent Chrome/WebKit trust checks, Safari/macOS/iOS,
  and managed application clients.
- TLS resumption with explicit evidence of original key exchange, lifetime,
  key rotation, and performance tradeoffs; keep 0-RTT disabled until reviewed.
- [x] Frontend certificate/key validation, versioned directory stores, authenticated
  health checks, graceful Nginx reload, rollback and interrupted-transaction recovery.
- [x] External PEM/DER/PKCS#7/PFX import, encrypted-key handling and explicit CA trust.
- [x] Credential/runtime adapter contracts and non-exportable key-reference model.
- [x] PKCS#11 software-token driver, nonexported-key store, signed challenge,
  actual hybrid TLS, certificate/key rotation and verified recovery.
- [x] Managed Linux pilot install/start/update/stop and runtime-update recovery.
- [x] Certbot deploy hook/renewal orchestration, expiry/endpoint metrics, alert rules and unit templates.
- [x] CryptoPro component diagnostics, serial-based cpnginx draft and vendor-client probe.
- GOST/CryptoPro SDK/runtime/store/verifier driver and actual vendor stand acceptance;
  hardware-HSM and OS-store interoperability. Bring-up tools do not establish support.
- Live ACME staging/production issuance on the selected domain/challenge, backend
  CA/key rotation, multi-instance coordination and deployment monitoring acceptance.
- WAN/MTU/packet-loss tests and realistic application responses.
- Documented fronting-proxy trust policies and application compatibility.
- Measured operational limits and acceptance criteria for a real deployment.

## Release supply chain

- Maintain OS/application SBOM coverage and complete disposition of the reference
  image's remaining findings; evaluate a smaller runtime.
- Signed images/bundles, provenance, source-to-artifact traceability, and verification instructions.
- Scheduled dependency update process and separately tested architectures.
- Independent security review before a production-ready claim.

## Research track

Post-quantum certificate authentication and alternative standardized groups need
separate interoperability work. Research into a new cryptographic algorithm
requires a public specification, test vectors, attack analysis, and independent
cryptanalysis before any proposal to deploy it.
