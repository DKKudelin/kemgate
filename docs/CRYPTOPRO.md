# CryptoPro / GOST bring-up

**State: implementation scaffolding; vendor acceptance required.** No licensed
CSP/cpnginx, vendor TLS client, GOST test certificate or CryptoPro test stand was
available for this release. No successful GOST handshake is claimed. KEMGate does
not bundle or redistribute proprietary SDKs, licenses, containers or drivers.

The adapter separates certificate format, key container, TLS runtime and verifier.
A GOST certificate is not an ML-KEM key exchange. The reference OpenSSL/Go image
must not be treated as a GOST verifier or certified CryptoPro distribution.
The cpnginx path below is a separate vendor runtime, not a feature enabled by
adding a GOST certificate to the standard reference image.

## Prepare a licensed test environment

The operator installs the supported vendor components and provisions a dedicated
test service identity, store/container and certificate through the vendor tools.
Keep private keys in the provider/container. Follow your organisation's rules for
approved trust roots, revocation, licensing and certificate issuance. KEMGate
performs no automatic PFX export or trust-store import.

```bash
python3 tools/cryptopro.py doctor --sdk-root /opt/cprocsp \
  --nginx /actual/path/to/cpnginx
python3 tools/cryptopro.py config --server-name gost.example.test \
  --listen 127.0.0.1:9443 --serial 0x001122AABB \
  --upstream http://127.0.0.1:8080 > /tmp/kemgate-cpnginx-review.conf
```

`doctor` reports component presence only. It never interprets installed files as
valid licensing, accessible key material or working TLS. `config` produces a
**draft** using `listen ... sspi` and a certificate-store serial selector. Its
syntax comes from [the vendor deployment documentation](https://dss.cryptopro.ru/cpkey-cert/adminguide_nix/deploy/server.html).
Validate it using the actual cpnginx build and service identity; review vendor
protocol, trust and CRL settings. Run this listener separately from live traffic.
The draft currently forwards only to a loopback application. Remote encrypted
origins require the vendor runtime's own authenticated upstream configuration.

## Verify using the actual vendor client

`probe` accepts an explicitly installed vendor-compatible curl executable. It
uses certificate verification, an approved CA file, explicit SNI/name, a literal
connect IP and a successful HTTP status. It disables `.curlrc`, proxy routing
and redirects. It neither passes `--insecure` nor accepts a custom shell command.

```bash
python3 tools/cryptopro.py probe --curl /actual/path/to/vendor-curl \
  --connect 127.0.0.1:9443 --server-name gost.example.test \
  --ca-file /approved/gost-roots.pem
```

The result binds the verifier's version and SHA-256. A successful result proves
only the selected client's authenticated HTTP path. It does **not** establish
that GOST was negotiated: obtain independent vendor handshake/algorithm evidence.
The tool reports `gost_algorithm_verified: false` and
`pq_key_exchange_verified: false`; it never upgrades these from a parsed name.
There is no vendor auto-activation/rotation/recovery driver in this release.

## Acceptance required before activation

Record the OS/architecture, licensed CSP version/build, provider type, cpnginx
build/modules, verifier version/hash, service identity and certificate policy.
Use disposable or approved test credentials and retain only public metadata.

1. Correct GOST server certificate, chain, container access and trusted client
   complete TLS and the intended HTTP health request. Capture the actual TLS
   protocol, authentication/signature and key exchange through vendor diagnostics.
2. A wrong issuer, wrong server name, expired certificate, missing intermediate
   and unavailable/restricted container fail as expected. Test revocation according
   to the actual organisational policy.
3. Provision a replacement certificate/container and validate configuration,
   active requests, reload, authenticated confirmation, interrupted activation
   and verified return to the previous container/certificate.
4. Exercise each supported client and certificate family independently; isolate
   the GOST and standard PQ listeners/policies. Claim a combined GOST/PQ mode
   only after both runtime and client actually implement and negotiate it.
5. Implement the existing CredentialAdapter/RuntimeAdapter contracts against
   this verified vendor interface, including its store and verifier. Add real
   positive/negative integration evidence before registering it as implemented.

These are remaining stand-dependent tests and driver work, not completed tests.
The public bring-up utilities and their input-safety tests are available now.
