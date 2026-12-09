# Contributing

KEMGate welcomes reproducible bug reports, interoperability results, documentation
improvements, and narrowly scoped changes. Read the [architecture](docs/ARCHITECTURE.md)
and [security boundaries](SECURITY.md) before changing TLS behavior.

## Development

Use Linux, Python 3.11+, Docker Engine, and Go 1.26.12 or newer for the optional
load and certificate-health clients. Commands run from the repository root:

```bash
make check
make build
make lab
make bin/pqtls-healthcheck
sudo python3 tools/rotation_lab.py
```

Python uses only the standard library. The Go module also has no third-party
modules. Keep those dependency surfaces small. GitHub CI runs Python tests,
Go tests/vet, source publication checks, a runtime build, the real TLS lab,
and the certificate rotation/recovery lab with temporary group-restricted key copies.
Performance and browser experiments run separately on a prepared host.

For a TLS policy change, include a real handshake test and appropriate failure
cases: unsupported client, wrong CA, wrong hostname, and backend failure as
applicable. Observing a negotiated group is required; a supported-group list
does not prove a handshake. Keep frontend and backend evidence separate.

Record the environment and methodology for performance claims. Keep-alive is
not TLS session resumption. Do not compare unlike CPU limits or silently omit
failed requests. Mark untested clients as untested.

## Pull requests

Describe the behavior being changed, its reason, the relevant security boundary,
and the commands you ran. Keep generated keys, certificates, profiles, images,
archives, credentials, and host configuration out of Git. The publication check
is a useful guard, not a complete secret detector.

Do not submit a new cryptographic primitive as a deployment default. Algorithm
research requires a separate public specification and independent cryptanalysis.

Contributions intentionally submitted for inclusion are offered under the
project's Apache-2.0 license, subject to that license's contribution provisions.
Keep third-party copyright and license notices when adapting upstream material.

Report exploitable security problems through [SECURITY.md](SECURITY.md).
