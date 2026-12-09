# Architecture and security boundaries

KEMGate places a separately built OpenSSL runtime underneath an existing Nginx
binary and supplies policy generation and verification tools around it.
It uses standardized TLS key exchange and does not change the TLS wire protocol.

```mermaid
flowchart LR
    C[Browser or API client] -->|TLS: independent frontend policy| G[KEMGate / Nginx + OpenSSL]
    G -->|HTTPS: backend CA, name and group policy| R[Remote origin]
    G -->|HTTP: numeric loopback only| L[Local application]
    P[Authenticated probe] -->|Negotiated group and certificate verification| G
```

## Runtime

The Dockerfile pins the official Nginx base by digest. It builds OpenSSL from
a SHA-256-checked source archive into `/opt/pqtls`. `LD_LIBRARY_PATH` directs
the Nginx binary and OpenSSL CLI to those libraries. A separate assembly stage
copies their ELF dependency closure and required CA/configuration files into
a scratch image. It retains package/version and copyright metadata only for
the copied file subsets. The distro OpenSSL executable/libraries, shell,
package manager, and optional Nginx modules are not copied.

`/usr/share/kemgate/runtime-files.json` records each copied file's SHA-256,
source path, and package owner. `make runtime-check` independently exports the
image, verifies that manifest, and rejects untracked ELF files and forbidden
utilities. The source-built OpenSSL is recorded separately in the inventory.

The reference containers use UID 10001, read-only root filesystems, no Linux
capabilities, explicit CPU/memory/PID limits, and writable temporary storage.
Private keys use individual read-only mounts in the static lab or a dedicated
read-only directory store for checked frontend rotation. No automatic production configuration
or host-library replacement is performed.

## Policy and trust

`pqtls.py render` generates a complete Nginx configuration. Frontend `compat`
allows classical fallback; `strict` allows only X25519MLKEM768 over TLS 1.3.
Backend HTTPS independently defaults to strict PQ and requires explicit trust
roots and the expected DNS certificate name. HTTP is accepted only for a
numeric loopback origin. In a container, loopback means that container unless
the operator deliberately uses host networking.

The gateway terminates TLS and sees plaintext. It is trusted with application
data and its private key. A remote backend is another TLS endpoint. A CDN or
load balancer in front adds another independent endpoint. TLS protection must
be evaluated per hop, with explicit trust in every terminator.

Certificate signatures remain classical. Hybrid key exchange improves a
different part of the handshake; it does not change the trust anchor or make
RSA/ECDSA authentication post-quantum. Session tickets/resumption and early
data are disabled in this preview.

The generated gateway expects direct client connections. It replaces forwarded
IP/protocol headers rather than trusting client-supplied values. Deployments
behind another proxy need a reviewed trusted-proxy policy. Unrecognized SNI
names are rejected during the handshake.

## Evidence

The probe requests a particular group and validates the certificate chain and
hostname. It reads OpenSSL's diagnostic stream separately from the untrusted
HTTP response; only standalone diagnostic fields are interpreted as TLS evidence.
HTTP status and TLS success are reported separately. An observed frontend
handshake does not prove the backend's algorithm or the application security.

The disposable lab controls both endpoints and verifies both hops. Negative
cases cover unsupported clients, wrong frontend/backend CA and hostname,
unknown SNI, classical backend rejection, and recovery after configuration fixes.
The runtime is pinned to the inspected image ID during each lab run.

The load client uses Go's verified TLS connection state for frontend evidence.
Controlled-origin JSON supplies backend evidence. The benchmark fixture forces
fresh backend connections and checks their request count and session reuse.
This temporary fixture behavior is separate from the normal gateway renderer.

Browser experiments use temporary diagnostic headers from the controlled gateway,
an exact-destination loopback CONNECT proxy, and isolated contexts. Transport
checks temporarily ignore the test CA, with a separate negative trust check.
Separately, a new Firefox process imports the temporary private CA using a
per-process policy file. Its isolated profile uses normal certificate validation
for both policies and rejects a different issuer and certificate hostname.
This establishes private-CA trust in that Firefox build, not public WebPKI or
Safari compatibility. The system trust store is not modified.
See [Playwright launch configuration](https://playwright.dev/docs/api/class-browsertype)
and [Firefox certificate policy](https://firefox-admin-docs.mozilla.org/reference/policies/certificates/).

## Certificate control plane

The optional host-side certificate tool validates an existing pair, creates a
restricted version directory and atomically switches a relative `current`
symlink under a per-store lock. A fsynced pending marker binds the previous and
candidate versions to one container/image, trust input and health target.
No controller, shell or Docker socket is added to the gateway image.

The Nginx adapter requires a read-only directory mount and the reference launch
configuration. It tests and reloads Nginx, then observes the candidate leaf DER
fingerprint, verified issuer/hostname, hybrid group and HTTP status on three
fresh connections. These observations come from one Go TLS connection per check;
HTTP content cannot supply the certificate or negotiated-group fields.
Failed activation restores and verifies the previous pair; unresolved or
interrupted transactions require explicit recovery. ACME issuance, multi-node
coordination and backend trust rotation are outside this adapter.
See [certificate operations](CERTIFICATES.md) for the complete scope and limits.

Credential import is a separate adapter layer: public certificate format,
private-key source, crypto provider and TLS runtime are independent. The reference
adapter normalizes PEM/DER/PKCS#7/PFX, assembles one signature-verified issuer path
and leaves trust roots explicit. Passwords travel over a descriptor; private keys
never enter metadata. `PreparedCredential` can represent a provider key handle;
the file runtime refuses such handles until a matching driver is integrated.
The provider registry distinguishes implemented functionality from vendor
integration contracts. See [credential/provider architecture](CREDENTIALS.md).

## Optional provider and lifecycle paths in 0.7

The file adapter and the optional PKCS#11 adapter share credential/runtime
contracts and the rotation journal. The PKCS#11 path keeps a certificate plus a
key selector, proves possession with a challenge (RSA uses PSS), and verifies
actual TLS after fork/reload. An operator profile selects reviewed modules and
mounts, with a PIN file outside the version store. Hardware/vendor acceptance
is distinct from software-token evidence.

The host pilot controller owns one explicitly labelled container and dedicated
state directory. Its deployment journal binds immutable configuration snapshots
and image IDs, verifies a replacement runtime, and restores a previous deployment
on failure. It does not own application traffic routes or other containers.
Certbot remains responsible for ACME issuance; KEMGate validates and activates
that lineage's result. Monitoring exports local metrics for existing infrastructure.

CryptoPro's serial/container-based runtime and its verifier are a separate
integration. The bring-up tools do not register an untested SDK/store driver or
infer GOST/PQ interoperability from a certificate format. See [the pilot](PILOT.md),
[PKCS#11](PKCS11.md), [renewal](RENEWAL.md) and [CryptoPro](CRYPTOPRO.md) guides.
