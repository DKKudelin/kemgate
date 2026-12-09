# External and departmental credentials

KEMGate is an integration wrapper. The issuer, file format, key location,
cryptographic provider, TLS runtime and authenticated verifier are separate
choices. Importing a certificate does not change its signature algorithm,
turn it into a PQ certificate, or make it trusted by another application.

## Current capability matrix

| Input / integration | State in 0.7 | What it does |
|---|---|---|
| PEM certificate/full chain + PEM key | Implemented | Validate and install an externally issued TLS certificate |
| DER/CER certificate + PEM/DER key | Implemented | Normalize into the existing restricted version store |
| PKCS#7/P7B issuer bundle, PEM or DER | Implemented | Extract certificates and assemble one unambiguous issuer path |
| PKCS#12/PFX/P12 with one key | Implemented | Verify MAC/password, extract key locally, build chain |
| Encrypted PKCS#8 or traditional PEM key | Implemented | Decrypt locally using a password descriptor |
| Legacy RC2/3DES PFX container | Explicit opt-in | Decode with host OpenSSL legacy provider; gateway crypto is unchanged |
| RSA / ECDSA / Ed25519 file keys | Reference adapter | Uses existing OpenSSL/Nginx and Go TLS; live external-chain test covers RSA/ECDSA |
| GOST / CryptoPro | Integration contract | Requires provider/SDK, matching runtime and authenticated verifier |
| PKCS#11 / non-exportable key | Optional software-token pilot | [Provider, handle store, Nginx reload and authenticated TLS](PKCS11.md); hardware acceptance still required |
| OS certificate store / Java JKS/JCEKS | Integration contract | Requires platform codec/SDK or an explicit supported export |
| Unknown or future algorithms | Extension point | Inspect and add an adapter; default runtime rejects unsupported algorithms |

An integration contract is not an installed or tested vendor driver. No GOST
handshake, CryptoPro SDK, PKCS#11 hardware, OS key store or vendor certification
is claimed. Changing only a crypto provider does not establish support in Go,
browsers, TLS signature negotiation or hybrid key exchange. Those are tested
as a complete adapter/runtime/client combination.

```bash
python3 tools/certificates.py providers
python3 tools/certificates.py inspect --cert /secure/department/server.cer
```

`inspect` reads public certificate metadata only. It reports `trusted: false`
and `installed: false`; algorithm recognition is not chain validation or TLS
interoperability evidence. A departmental signing/client certificate may lack
the DNS SAN and server-auth purpose required for a TLS server. Obtain a suitable
server certificate from the issuer instead of removing those checks.

## Install an externally issued certificate

Use the [directory store and container mounts](CERTIFICATES.md). For an existing
pilot use `rotate` with the same credential arguments and the container/health
options; `init` below creates a new store before the gateway starts.

Separate leaf, encrypted key, issuer bundle and trust root:

```bash
sudo python3 tools/certificates.py init \
  --store /etc/kemgate/pilot-certs --server-name example.com \
  --cert /secure/department/server.cer \
  --key /secure/department/server-encrypted.key \
  --chain /secure/department/issuers.p7b \
  --ca-file /secure/approved/department-root.cer \
  --password-file /secure/secrets/import-password
```

The parent `/etc/kemgate` must already exist. Extensions do not select a parser:
PEM, DER and PKCS#7 are detected from content. `--cert-format pem|der|pkcs7`
can make the certificate format explicit. Repeat `--chain` for separate issuer
files. Certificates are deduplicated and ordered by issuer plus verified parent
signature; unrelated or ambiguous paths are rejected. A self-signed root is
removed from the served chain. Bundled roots never become trusted implicitly.

An externally supplied PFX/P12 containing the key and chain:

```bash
sudo python3 tools/certificates.py rotate \
  --store /etc/kemgate/pilot-certs --container kemgate-pilot \
  --connect 127.0.0.1:8443 --server-name example.com \
  --pkcs12 /secure/department/server.pfx \
  --password-file /secure/secrets/import-password \
  --ca-file /secure/approved/transition-roots.pem
```

The password file must be owned by the operator running the tool and accessible
only to that owner, for example root-owned mode 0600 when using sudo. It contains
one password line. Passwords are passed to OpenSSL through a pipe descriptor,
never in command arguments or environment variables. There is no `--password`
argument, private-key output or automatic export of a hardware key.
Decryption happens on the host. A file-key adapter installs an unencrypted PEM
copy with the existing restricted permissions so Nginx can read it; the original
input is unchanged. Protect the host and retained rollback versions accordingly.

PFX import requires exactly one key and an integrity MAC; wrong passwords,
missing MAC, malformed containers, multiple matching leaves and extra key material
are rejected. `--allow-legacy-pkcs12` explicitly enables decoding an old container
if the host has OpenSSL's legacy provider. There is no automatic legacy fallback,
no MAC bypass and no weaker gateway cipher policy. Modern export from the issuer
is preferable when available. See [OpenSSL PKCS#12](https://docs.openssl.org/3.5/man1/openssl-pkcs12/)
and [PKCS#7](https://docs.openssl.org/3.5/man1/openssl-pkcs7/).

## Trust and changing authorities

`--ca-file` is an explicit validation/probe trust input, not a system trust-store
installer. If the CA is private, browsers and application clients must receive
the approved root through their own managed trust policy. KEMGate does not add
roots to the host, browser profiles or arbitrary client machines.

For a rotation between issuers, use an approved transition bundle containing
both the old and new roots so the baseline, candidate and rollback can all be
verified. Keep that same bundle for interrupted-transaction recovery. The root
bundled in a PFX/P7B is untrusted input until independently approved in `--ca-file`.
Default validation uses host trust roots and the image's separate system roots;
an explicit bundle makes private-CA pilots repeatable.

The server sends leaf then intermediate certificates; a root-only client must
validate that chain. The integration lab tests a disposable external root,
issuing CA and RSA leaf, imports a password-protected PFX, and verifies a fresh
hybrid TLS/HTTP connection using only the root. Wrong password and missing
intermediate controls leave the current release unchanged. See
[Nginx certificate chains](https://nginx.org/en/docs/http/configuring_https_servers.html).

Revocation/OCSP/CRL checks, issuance policy, organization-specific compliance
and certification are separate requirements. Current chain validation uses
OpenSSL authentication level 2, server purpose, DNS name, time and minimum
remaining lifetime. Successful import does not establish revocation status or
organization-specific compliance.

## Adapter SDK boundary

[credential_adapters.py](../tools/credential_adapters.py) defines
`CredentialAdapter`, `PreparedCredential`, `KeyReference`, `AdapterRegistry`
and `RuntimeAdapter`. `certificates.py` supplies the reference Nginx runtime.

- A credential adapter declares actual formats, algorithms, key sources and
  runtime/verifier requirements. Its `prepare` returns a normalized credential
  or a provider-specific key reference; its `validate` uses that provider's
  validation rules and returns public metadata. External adapters need not use
  OpenSSL's parser or algorithms. The wrapper does not invent a new crypto algorithm.
- `KeyReference` carries a locator such as a PKCS#11 URI, CryptoPro container or
  OS-store handle. A PIN/password belongs in a separate secret reference, never
  in the locator. `--key-ref 'pkcs11:token=pilot;id=%01;type=private'` routes the
  opaque handle to the selected credential adapter; it never opens it as a file
  or exports a hardware key. The current file adapter rejects provider handles until the
  matching store/runtime implementation is integrated.
- A runtime adapter implements preflight, reload, authenticated health and
  convergence checks. Vendor support must also supply installation/key binding,
  transactional recovery and real positive/negative client tests. A Go verifier
  for ordinary certificates cannot be assumed to verify GOST; see
  [Go X.509 algorithms](https://pkg.go.dev/crypto/x509#PublicKeyAlgorithm).
- Reviewed extensions register explicitly in the credential registry and runtime
  driver map. There is no input-driven Python-module loading, downloaded plugin,
  arbitrary shell-command hook or silent fallback to another key/provider.

This keeps the wrapper extensible while distinguishing parsed inputs, an
installed provider and verified TLS interoperability. The reference adapter
remains one concrete implementation, with its capabilities reported separately.

The optional [PKCS#11 driver](PKCS11.md) implements both contracts using an
operator profile, a separate handle store and an actual Nginx provider runtime.
Its stricter selector requires token/id/type; use its dedicated CLI rather than
the file-only `certificates.py` installation path. [CryptoPro bring-up tools](CRYPTOPRO.md)
remain separate from a complete licensed vendor driver.
