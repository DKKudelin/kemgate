# KEMGate

**Hybrid post-quantum TLS for existing web infrastructure.**

[Русский](README.ru.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Operations](docs/OPERATIONS.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md)

KEMGate is a TLS gateway and verification toolkit for introducing hybrid
post-quantum key exchange into existing HTTPS deployments. It combines Nginx
and OpenSSL with configuration generation, authenticated TLS probes, isolated
integration tests, bounded benchmarks, and browser compatibility checks.

**Status: engineering prototype, v0.7.0.** Use it to evaluate a migration and
run a controlled pilot. Production acceptance and an independent security
review remain open work.

## What it provides

- TLS 1.3 key exchange using `X25519MLKEM768`, the hybrid of X25519 and ML-KEM-768.
- A gateway in front of an HTTP application or an HTTPS origin.
- Separate compatibility and mandatory-PQ policies for frontend and backend.
- Probes that verify the actual negotiated group, certificate chain, and hostname.
- Positive and negative tests of both TLS hops, plus performance and browser tools.
- Certificate/key validation, versioned directory stores, checked Nginx reload,
  automatic rollback on failure, and interrupted-transaction recovery.
- Import externally issued PEM/DER, PKCS#7 chains and password-protected PFX/P12;
  inspect provider requirements through an extensible credential/runtime adapter contract.
- [PKCS#11 software-token pilot](docs/PKCS11.md) with nonexported keys and checked rotation.
- [Managed install/start/update/recovery](docs/PILOT.md), [Certbot renewal hooks and alerting](docs/RENEWAL.md).
- [CryptoPro bring-up tools](docs/CRYPTOPRO.md); licensed vendor interoperability remains untested.
- A runtime pinned to Nginx 1.30.8 and OpenSSL 3.5.10; see [dependency inventory](docs/DEPENDENCIES.md).

Cryptographic primitives and TLS are implemented by upstream OpenSSL.
KEMGate develops integration, policy, verification, and test tooling.
Certificate signatures and authentication remain classical in this prototype.

## Start with the isolated lab

Requirements: Linux, Docker Engine, Python 3.11+, Make, Git, and a local OpenSSL
executable for temporary certificates. The reference platform is Linux/amd64.
The build downloads the pinned base image and OpenSSL source.

```bash
git clone https://github.com/DKKudelin/kemgate.git
cd kemgate
make build
make test
make doctor
make runtime-check
make lab
```

Expected result: `make doctor` reports `supports_hybrid_group: true`, and all
lab checks pass. The lab creates an internal Docker network, publishes no host
ports, and removes its own containers, network, and temporary certificate keys.
The result is written to `reports/lab.json`. Existing services and the host's
OpenSSL installation are not modified.

Commands assume the repository directory. Docker access is required and grants
substantial host privileges; run the lab on a development machine or CI runner.

## Policies and use cases

| Policy | Frontend TLS | Key exchange | Appropriate starting point |
|---|---|---|---|
| `compat` | 1.2 and 1.3 | Hybrid preferred; classical groups allowed | Public-site compatibility pilot |
| `strict` | 1.3 only | X25519MLKEM768 required | Managed clients and private APIs |

`compat` includes classical connections; those connections are not reported as
PQ. `strict` rejects clients without the hybrid group. The HTTPS backend policy
is independent and defaults to `strict`, even for a `compat` frontend.

For an existing application, put the gateway at the TLS termination point.
Plain HTTP is permitted only to a numeric loopback address. Remote origins
require HTTPS, a trusted CA, and the expected certificate name. An explicit
`--backend-profile compat` allows classical origin TLS and must be accounted
for when evaluating the whole route.

A CDN, external load balancer, or TLS-terminating proxy is a separate endpoint.
Updating an origin alone does not update the browser-to-edge connection.
The gateway can read the application traffic; this is hop-by-hop TLS.

## Probe an existing endpoint

```bash
python3 pqtls.py probe \
  --connect example.com:443 \
  --server-name example.com \
  --client-image pq-tls:0.7.0
```

For a private CA, add `--ca-file /absolute/path/ca.pem`. The probe requests
the hybrid and validates the certificate chain and hostname. Exit code 0 means
a verified hybrid handshake; 2 means it was not confirmed or an error occurred.
`http_status` is separate: an HTTP 403 or 502 can follow a successful TLS
handshake. `doctor` checks client capabilities only. The probe observes the
endpoint actually reached, which may be a CDN.

The CLI and image retain the internal names `pqtls.py` and `pq-tls`.

## Prepare a gateway configuration

```bash
python3 pqtls.py render \
  --server-name example.com \
  --listen 127.0.0.1:8443 \
  --cert /etc/pqtls/tls/fullchain.pem \
  --key /etc/pqtls/tls/key.pem \
  --upstream http://127.0.0.1:8080 \
  --profile compat \
  --output /tmp/kemgate-review.conf
```

This writes a complete Nginx configuration and refuses to overwrite an existing
file. Supply real certificates and review the configuration before running it.
It does not install or reload a service. See the [operations guide](docs/OPERATIONS.md)
for container mounts, private-key permissions, backend TLS, and rollback.

## Verification and recorded evidence

```bash
make check        # Python tests, Go tests/vet, public-file and lock consistency checks
make runtime-check # Export the image and verify copied files, hashes and ELF provenance
make lab          # Actual authenticated TLS handshakes and failure cases
sudo make rotation-lab # Real rotation, active requests, rollback and recovery; requires Go
make pkcs11-build # Optional provider runtime and separate software-token fixture
sudo make pilot-lab # Provider keys, deploy hook, lifecycle and recovery
make benchmark    # Requires Go 1.26.12+; bounded local measurements
make browsers     # Requires Node/npm and separately installed browser engines
```

The minimum Go toolchain is recorded in [.go-version](.go-version).
`GO=/path/to/go` selects an isolated installation. The core Python CLI has no
third-party Python dependencies. Browser automation pins `@playwright/cli@0.1.25`;
see [browser prerequisites](README.ru.md#нагрузка-и-браузеры).

See [benchmark results](reports/benchmark.md), [browser results](reports/browsers.md),
and the [reference evidence directory](reports/reference/README.md). Measurements
are local, CPU-limited, small-response tests, not production capacity promises.
Linux Playwright WebKit results do not establish Safari/macOS/iOS support.
The three-engine transport matrix uses a temporary test-certificate exception.
A separate Firefox phase installs a disposable private CA into an isolated
profile and verifies both profiles, unknown-issuer rejection, and wrong-hostname
rejection with certificate validation enabled. Public WebPKI and equivalent
Chrome/WebKit trust checks remain open work.

## Current boundaries

- Certificate authentication remains classical.
- TLS tickets/resumption and early data are disabled; HTTP keep-alive is separate.
- The reference configuration assumes a direct client; trusted proxy chains need configuration.
- WebSocket, gRPC, HTTP/3 and mTLS remain open work. Certbot orchestration and
  deploy hooks are implemented; live CA/challenge acceptance requires the actual domain.
- Frontend certificate rotation supports one reference Nginx container per dedicated
  directory store. See [certificate operations](docs/CERTIFICATES.md) for permissions,
  the required mount topology, health checks, and recovery limits.
- [External/departmental credentials](docs/CREDENTIALS.md) separate supported import
  formats from provider integrations. PKCS#11 has a software-token pilot;
  hardware-HSM and OS-store acceptance remain open. CryptoPro has bring-up tools,
  with SDK/store driver and actual vendor interoperability still required.
- Independent security review, complete vulnerability disposition, signed distribution, WAN/packet-loss tests,
  and production acceptance remain on the [roadmap](ROADMAP.md).
- The final image uses scratch plus a file allowlist: Nginx, OpenSSL, their ELF
  dependencies, CA/configuration data, and provenance/license metadata. It has
  no shell or package manager. Optional dynamic Nginx modules are not included.

A reference [SBOM and image audit](reports/image-audit.md) are included.
The dated OS scan reports 0 Critical/High entries, 1 Medium, 15 Low and 6 Unknown.
The [minimization assessment](docs/IMAGE-MINIMIZATION.md) accounts for the previous
High findings and the actual files removed. Package metadata is retained for
the copied file subsets, and the audit rejects incomplete scanner inventories.
These results do not constitute production approval or a complete vulnerability assessment.

## Standards and contributing

- [ML-KEM / FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [Hybrid TLS groups / RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- [Nginx SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and [SECURITY.md](SECURITY.md)
for security reports. Original project code and documentation are licensed under
[Apache-2.0](LICENSE). Upstream terms are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
