# Security policy

## Project status

KEMGate 0.6.x is an engineering preview. There is no production support SLA or
independent security audit. Security fixes are developed on `main`; earlier
prototype archives are historical and are not maintained release branches.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository when available:

https://github.com/DKKudelin/kemgate/security/advisories/new

If that form is unavailable, contact the maintainer through a contact method
listed on their GitHub profile. A public issue may request a private reporting
channel without including exploit details, credentials, keys, or sensitive logs.
No dedicated security mailbox or response-time commitment is currently offered.

Include the affected commit/runtime image, commands, observed and expected
behavior, impact, and a minimal isolated reproducer. Report upstream OpenSSL
or Nginx issues through the corresponding upstream security channels as well.

## Security boundaries

- Hybrid key exchange is not post-quantum certificate authentication.
- `compat` allows classical connections. `strict` requires the hybrid.
- A probe result describes one authenticated TLS endpoint at the time checked.
- Gateway-to-origin TLS is a separate policy and trust decision.
- A TLS-terminating gateway can read application traffic.
- The generated configuration assumes a direct client connection and replaces
  incoming forwarding headers. Additional trusted proxies need explicit design.
- The lab CA and diagnostic response headers are temporary test infrastructure.
  They must not be used as production trust anchors or as peer-independent evidence.

## Dependency maintenance

Pins improve traceability but do not prevent vulnerabilities. Review current
upstream advisories, update affected components, rebuild, and rerun the TLS
lab. Track the copied Debian file subsets and the separate `/opt/pqtls` OpenSSL;
review build-stage dependencies separately. The sparse package metadata is
provenance for the retained files, not a complete Debian installation.
See [dependency maintenance](docs/DEPENDENCIES.md).
The [reference image audit](reports/image-audit.md) publishes unresolved findings;
its scan success must not be interpreted as production security approval.
