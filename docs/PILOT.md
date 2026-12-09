# Managed Linux pilot

KEMGate 0.7 adds a host-side pilot controller. The gateway still uses standard
TLS/OpenSSL algorithms. It does not replace your application or install itself
into another server. The existing Nginx/Apache/application remains behind the
new listener. Excluded vendor products are not dependencies.

This is an engineering preview. Use an assigned test domain/listener and route
traffic only after application/client tests. Root or equivalent Docker access is
required; Docker socket access is privileged despite container hardening.

## Install and start

On Linux, install Python 3.11+, maintained host OpenSSL 3.x, Docker, make, and the
Go toolchain listed in `.go-version`. From the reviewed repository:

```bash
make build check bin/pqtls-healthcheck
sudo install -d -m 0750 -g 10001 /etc/kemgate /var/lib/kemgate
sudo install -m 0600 examples/pilot.json /etc/kemgate/pilot.json
# Edit this operator-owned file: real DNS name, source certificates, backend.
sudo python3 tools/operations.py plan --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py install --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py start --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py monitor --config /etc/kemgate/pilot.json
```

Prepare your issued fullchain/key at the configured source paths first. Keys stay
on the local host. For a departmental CA, add `credentials.ca_file` pointing to
an explicitly approved PEM/DER/P7 root bundle. Client machines need their own
approved trust deployment; importing a server certificate does not do that.
Use [credential import](CREDENTIALS.md) to normalize PFX/encrypted inputs first.
The managed file source reads an unencrypted PEM key from its protected local
source and installs a restricted copy in the dedicated store.

`install` validates certificate purpose/name/chain/key/lifetime and actual
`nginx -t`, copies material into a dedicated store and snapshots configuration.
It does not start traffic or enable timers. `start` runs one managed container,
then verifies its certificate, name, trust, hybrid group and HTTP status. A failed
initial health check returns failure and leaves the container/state available
for diagnosis; use `stop` to remove that managed container.

The controller accepts no arbitrary Docker arguments or shell hooks. Container
names begin with `kemgate-`; a state-specific label prevents replacing unrelated
containers. Images must already exist locally and are resolved to image IDs.
The reference image runs as 10001:10001 with read-only mounts, no capabilities,
no-new-privileges and CPU/memory/PID limits.

The example uses Linux host networking and binds loopback 8443. A public listener
requires an explicit listen address and a reviewed traffic/firewall change.
Plain HTTP upstreams are allowed only on loopback. A remote origin requires
HTTPS, `backend_name` and `backend_ca`; its default policy is `strict`.

For PKCS#11 use `credentials.kind: "pkcs11"`, `cert`, `key_ref` and
`provider_profile`, removing `key`, and select the optional image. See
[the token pilot](PKCS11.md). The normal file controller does not load proprietary
GOST algorithms: use [the CryptoPro bring-up tools](CRYPTOPRO.md).

## Update, stop and recover

```bash
sudo python3 tools/operations.py status --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py check --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py rotate --config /etc/kemgate/pilot.json
# Build/load and review the candidate image first; never use an unreviewed digest.
sudo python3 tools/operations.py update --config /etc/kemgate/pilot.json \
  --image reviewed-local-image:version
sudo python3 tools/operations.py recover --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py stop --config /etc/kemgate/pilot.json
```

Certificate reload uses the established journal and verified rollback. Runtime
update first checks the candidate's actual configuration, journals the old/new
deployments, replaces the managed container and checks fresh TLS/HTTP. A failed
confirmation restores the previous image/configuration and verifies it. A crash
leaves a journal for `recover`. Old deployments, certificates and images are
retained. Do not prune an image required for recovery. Stop retains local state.

Runtime replacement has a service interruption; this is a single-instance pilot,
not a rolling cluster deployment. Certificate reload has separate active-request
tests. Automatic application rollback, traffic routing, firewall changes and
cross-host orchestration are outside this controller.

The operator config, trust snapshot and provider profile are bound to a deployment.
Keep their bytes unchanged after installation. Source certificate/key contents
may change at the same paths for renewal. For a configuration, trust-root, token
profile or provider-image migration, create another reviewed pilot configuration
and listener, test it, and switch the route explicitly. PKCS#11 key replacement
within one token can also use its dedicated rotation CLI.

## Supervision and evidence

The container uses Docker's `unless-stopped` restart policy. Health failures do
not silently relax `strict` TLS policy. Configure your existing monitoring to
use the metrics and [alert rules](RENEWAL.md).

`make pkcs11-build pilot-lab` runs disposable software-token, file-certificate,
update and recovery checks on an internal network. It uses no public ports or
production certificates. The report lists exact source/binary/image hashes.
A passed lab does not establish hardware-HSM, proprietary SDK, production-load
or public-CA issuance acceptance.
