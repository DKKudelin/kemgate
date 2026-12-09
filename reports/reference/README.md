# Reference evidence

This directory records the local public-preview verification series. Raw reports
contain source SHA-256 hashes, runtime image ID, environment/methodology, and
observed outcomes. They describe the recorded run, not all deployments.

Fresh `make lab`, `make rotation-lab`, `make benchmark`, and `make browsers` runs write into the parent
reports directory. Generated JSON there is ignored by Git. Reviewed reference
copies are kept here so public measurement claims can be examined.

- [Authenticated TLS lab](lab.json)
- [Certificate rotation, active requests, rollback and recovery](rotation.json)
- [PKCS#11/software-token and managed-pilot lifecycle](pilot.json)
- [Optional provider image audit](pkcs11/audit.json), [filesystem provenance](pkcs11/runtime.json),
  [SBOM](pkcs11/sbom.cdx.json) and [OS findings](pkcs11/os-vulnerabilities.json)
- [Bounded benchmark](benchmark.json)
- [Linux browser matrix](browsers.json)
- [CycloneDX inventory](sbom.cdx.json)
- [Direct image OS-package scan](os-vulnerabilities.json) and [audit metadata](audit.json)
- [Exported filesystem and provenance verification](runtime.json)
- [Host CPU contention sample during the benchmark](host-environment.json)
- [Historical incomplete 0.5 load attempt](benchmark-interruption.json), excluded from release measurements

See the [image audit summary](../image-audit.md) for unresolved findings and scope.

The benchmark is local, with fixed CPU/memory limits, small JSON responses,
fresh PQ backend handshakes, and explicit keep-alive accounting. Browser tests
have the certificate-trust and platform limitations described in the root README.

The 0.7 pilot report covers actual RSA/PSS token authentication with hybrid key
exchange, rejected PIN/key/SNI/classical controls, certificate and key replacement,
confirmed recovery and managed runtime replacement. Software-token evidence does
not establish hardware-HSM or CryptoPro compatibility. The ACME deploy hook is
exercised with a disposable issued certificate; no live CA issuance is claimed.
The optional image's custom provider has source-pin/ELF provenance, not full
OS-scanner vulnerability coverage for that source-built component.
