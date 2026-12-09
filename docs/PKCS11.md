# PKCS#11 keys and HSM integration

The optional driver implements the same credential/runtime contracts as the file
adapter. The tested implementation uses pkcs11-provider 1.3.0, Nginx/OpenSSL STORE
and SoftHSM2. Actual hardware, network HSMs, mechanisms, firmware, fork/session
behaviour, access controls and failure recovery require vendor acceptance.
SoftHSM is a software token whose object files reside on disk, not a physical
security boundary. KEMGate never exports its private-key objects into PEM.
The recorded token TLS series covers RSA/PSS. The ECDSA adapter path has unit
coverage; other token mechanisms/curves need their own runtime interoperability tests.

## Build and configure

```bash
make pkcs11-build bin/pqtls-healthcheck
sudo make pilot-lab
```

This builds the reference image, an optional minimal PKCS#11 runtime, and a
separate build/test fixture. The fixture contains development utilities and must
not be used as the gateway. The provider source archive is SHA-256 pinned in
`integrations/pkcs11/Dockerfile` and `sources.lock.json`. Signed apt packages are
not snapshot-pinned. Neither byte-identical builds nor a full upstream test suite
are claimed.

For an operator-provisioned token, prepare these files locally:

```bash
python3 tools/pkcs11.py config > /etc/kemgate/pkcs11/openssl.cnf
# For the supplied SoftHSM driver only:
# directories.tokendir = /pkcs11
# objectstore.backend = file
# log.level = ERROR
# slots.removable = false
# library.reset_on_fork = true
```

Create `softhsm2.conf` with those five settings and a separate `pin.txt` with one
PIN line ending in newline. Provide operator ownership, group 10001 and mode
0440 for the two configs and PIN; use restricted parent directories. The runtime
must be able to read token objects as 10001:10001. The JSON profile itself must
be operator-owned mode 0600. Copy/edit [the sample](../examples/pkcs11-profile.json).
No real PIN belongs in Git, a URI, command arguments, environment variables or logs.

The production adapter passes only a PIN file path into OpenSSL configuration.
It does not change a token object's exportability policy. Provision and verify
the required `CKA_SENSITIVE`/`CKA_EXTRACTABLE` attributes using the vendor tools;
the disposable fixture checks nonextractability explicitly. A challenge signature
proves possession, not hardware identity or attestation.
The disposable lab's token-initialization utilities require their throwaway PIN
in child-process arguments; this exception is confined to generated test tokens.
The PIN and token objects are destroyed with the lab directory.

The token URI is restricted to an exact token label, object `id`, and `type=private`,
plus optional object/manufacturer/model/serial. Percent-encode binary IDs and
special characters. Queries, module selectors, inline PINs, duplicate fields and
wildcard key discovery are rejected. The profile/module comes from operator
configuration, never from imported certificates.

```bash
sudo python3 tools/pkcs11.py check --profile /etc/kemgate/pkcs11/profile.json \
  --cert /etc/kemgate/input/fullchain.pem \
  --key-ref 'pkcs11:token=pilot;id=%01;type=private' \
  --server-name example.com --ca-file /etc/kemgate/input/approved-roots.pem
```

Supply the leaf first, followed by intermediates. `check` validates trust/name/
purpose/lifetime and verifies a random challenge signature against the public
certificate. This proves key possession without requesting a private-key export.
RSA possession checks use PSS/SHA-256, as required for TLS1.3 authentication.
A successful signature still does not establish the worker's TLS path: the
subsequent real handshake checks the active provider/runtime after fork.

Use [the managed pilot](PILOT.md) for install/start/update/monitor. A handle store
contains fullchain, metadata and `key.conf`; there is no `privkey.pem`. Nginx
loads `store:pkcs11:...` from the selected release. `init`, `rotate`, `recover`
and `status` are also available directly in `tools/pkcs11.py`; see `--help`.

```bash
sudo python3 tools/pkcs11.py rotate --profile /etc/kemgate/pkcs11/profile.json \
  --store /var/lib/kemgate/pilot/certificates --container kemgate-pilot \
  --connect 127.0.0.1:8443 --server-name example.com \
  --cert /etc/kemgate/input/new-fullchain.pem \
  --key-ref 'pkcs11:token=pilot;id=%02;type=private' \
  --ca-file /etc/kemgate/input/approved-roots.pem
```

Keep the old token key and permissions until the rollback window has closed.
Recovery requires the previous key to remain available. No key deletion, token
initialization or PIN reset is performed by production commands. A failed token
or locked PIN may also make rollback impossible; retain out-of-band recovery.

The SoftHSM configuration enables its `library.reset_on_fork` option so workers
can reopen token state after Nginx forks. The profile uses the documented
`no-deinit`/early-load workaround for an
OpenSSL process-exit race. This can retain module state until process exit and
must not be copied blindly to hardware profiles. Vendor paths omit that quirk.
The renderer preserves `OPENSSL_CONF` and `SOFTHSM2_CONF` in Nginx workers;
Nginx otherwise clears inherited variables. These contain configuration paths,
never the PIN. A passed master-process signature or `nginx -t` does not replace
a real worker TLS handshake and reload test.
The current profile has fixed filesystem mounts. Device passthrough, network-HSM
credentials and proprietary drivers need a separately reviewed runtime/profile;
KEMGate does not download drivers or grant privileged container access.

Sources: [Nginx STORE key loading](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate_key),
[provider configuration](https://github.com/openssl-projects/pkcs11-provider/blob/v1.3.0/docs/provider-pkcs11.7.md),
[Nginx worker environment](https://nginx.org/en/docs/ngx_core_module.html#env),
[upstream SoftHSM shutdown issue](https://github.com/openssl-projects/pkcs11-provider/issues/310),
[SoftHSM configuration](https://github.com/softhsm/SoftHSMv2/blob/2.6.1/src/lib/common/softhsm2.conf.5.in),
[RFC7512 URI format](https://www.rfc-editor.org/rfc/rfc7512.html).
