# Frontend certificate operations

KEMGate provides an operator-run Linux host tool for one reference Nginx container.
It accepts an existing certificate/key from your CA or renewal client, supporting
[external formats and provider contracts](CREDENTIALS.md), including DER, PKCS#7,
PFX and password-protected inputs. The optional [pilot controller](PILOT.md)
adds lifecycle commands and [Certbot renewal/monitoring](RENEWAL.md).
Backend trust rotation, multi-container rollout and unattended recovery remain separate work.

## Layout and permissions

Mount one dedicated directory read-only at `/certs`. Configure the frontend with
`/certs/current/fullchain.pem` and `/certs/current/privkey.pem`. Do not mount those
files individually: a file bind mount can retain the old inode after replacement.

```text
pilot-certs/
  .lock                     operator only
  releases/<random-id>/
    fullchain.pem           operator + runtime group, 0440
    privkey.pem             operator + runtime group, 0440
    metadata.json           public certificate metadata, 0440
  current -> releases/<id>  relative, atomically replaced
  pending.json              present only during an unresolved transaction
```

Directories are operator-owned, group 10001, mode 0750; the reference runtime
uses UID/GID 10001:10001. The operator normally runs the tool as root to assign
this group. Parent directories must already exist. Only this tool may change
the store, and one store serves one gateway container. Local filesystems must
support atomic rename, advisory locks, hard links and directory/file `fsync`.
Network filesystems and concurrent external writers are unsupported.

Old versions retain private keys for rollback. They are not automatically pruned.
Apply the host's access, backup and key-retention policy; remove an obsolete
version only when no operation is running and it is neither current nor named
by `pending.json`. The gateway receives no Docker socket or certificate write access.

## Build and validate

Requirements: the normal Linux/Docker/Python prerequisites, local OpenSSL 3.x,
and Go 1.26.12+ to build the standard-library-only health checker. The health
binary runs in a short-lived container using the gateway's exact image ID.

```bash
make bin/pqtls-healthcheck
python3 tools/certificates.py check \
  --server-name example.com \
  --cert /secure/renewal/fullchain.pem --key /secure/renewal/privkey.pem
```

For a private CA, add `--ca-file /secure/roots.pem`. Without it, local OpenSSL
uses host trust roots during validation; the health checker uses the image's
system roots. Both must accept the chain. For repeatable private trust, supply
an explicit CA bundle containing certificates only, with no private keys;
its bytes are frozen for each operation and bound into
the pending transaction's context.

The chain must contain PEM certificates only, leaf first. The tool checks
certificate/key public-key equality, private-key consistency, DNS SAN presence,
server purpose, issuer chain, hostname, current time validity and a minimum
remaining lifetime. The default window is seven days; `--min-valid-seconds`
changes it. Every certificate supplied in the chain must meet that window.
The store contains normalized unencrypted PEM keys; encrypted inputs are decrypted
by the import adapter using an explicit password file. CA certificates as server
leaves, mixed certificate/key content, and multiple keys are rejected.
Revocation/OCSP/CRL checking is not implemented.
See [OpenSSL verify](https://docs.openssl.org/3.5/man1/openssl-verify/) and
[OpenSSL x509](https://docs.openssl.org/3.5/man1/openssl-x509/).

`check` exits 0 on success and 2 on failure, with public metadata/error JSON.
It does not print private keys or write them to a report. A scheduled `check`
can detect the configured expiry window; scheduling and alert delivery are
the deployment's responsibility.

## Initialize a controlled pilot

Use dedicated copies from your renewal client; its symlink inputs are accepted
and snapshotted. The tool does not change those input files.

```bash
sudo install -d -m 0750 /etc/kemgate
sudo python3 tools/certificates.py init \
  --store /etc/kemgate/pilot-certs --server-name example.com \
  --cert /secure/renewal/fullchain.pem --key /secure/renewal/privkey.pem

python3 pqtls.py render \
  --server-name example.com --listen 127.0.0.1:8443 \
  --cert /certs/current/fullchain.pem --key /certs/current/privkey.pem \
  --upstream http://127.0.0.1:8080 --profile compat \
  --output /tmp/kemgate-rotation.conf
```

Provide a local application on loopback 8080, review the generated config,
then validate it using the intended mounts:

```bash
docker run --rm --network host --read-only \
  --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --cpus 1 --pids-limit 64 \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777 \
  --mount type=bind,src=/tmp/kemgate-rotation.conf,dst=/etc/nginx/nginx.conf,readonly \
  --mount type=bind,src=/etc/kemgate/pilot-certs,dst=/certs,readonly \
  pq-tls:0.7.0 -t
```

To start the pilot, use the same arguments with `--name kemgate-pilot` and
replace `-t` with `-g 'daemon off;'`. Keep the foreground process supervised
by your deployment system. Host networking is deliberate for this loopback
example; the test lab instead uses an internal network without published ports.
The rotation adapter requires the reference `nginx -g 'daemon off;'` launch,
default configuration path, and exactly one static frontend certificate pair.
Custom entrypoints, config paths and multi-certificate virtual hosts are unsupported.

## Rotate and confirm

After the renewal client has finished writing the new pair:

```bash
sudo python3 tools/certificates.py rotate \
  --store /etc/kemgate/pilot-certs --container kemgate-pilot \
  --connect 127.0.0.1:8443 --server-name example.com \
  --cert /secure/renewal/fullchain.pem --key /secure/renewal/privkey.pem
```

Add the same explicit `--ca-file` for a private CA. `--path /healthz` and
`--status 204` can select an existing unauthenticated health route returning
200..299. The default is `/` and 200. No redirects are followed. Health responses
are bounded to 64 KiB. For an internal Docker network, use `--network NAME` and
the gateway's address on that network. Target the gateway directly: a CDN or
another TLS terminator would present a different certificate.

The tool locks the store, validates the candidate and running container's mount
topology, and requires a healthy current endpoint. It records the previous and
candidate releases, switches `current`, runs `nginx -t`, and requests reload.
It then requires three consecutive fresh connections with the exact candidate
leaf DER SHA-256, trusted issuer/hostname, TLS 1.3/X25519MLKEM768, no resumption,
and the expected HTTP status, all observed on each connection. This health policy
applies to both `compat` and `strict`; it does not claim that all compat clients
use PQ. The tool records frontend evidence only, not the backend's negotiated group.

On a reload or post-check failure, it restores the previous pair, reloads again,
and verifies that pair. The failed rotation still exits 2, with
`rollback_verified: true` when restoration was observed. Failure to verify rollback
retains `pending.json` and reports `recovery_required: true`. Reinstalling the
already active pair performs a healthy no-op without reload.

Nginx reload starts new workers while old workers finish active requests.
Idle keep-alive connections can close and clients may need to reconnect.
A successful signal command alone does not establish that new workers serve
the new certificate. See [Nginx configuration reload](https://nginx.org/en/docs/control.html).
The disposable lab checks an active rate-limited response and samples fresh
connections across a successful rotation; that is bounded evidence, not a
universal zero-downtime guarantee.

## Inspect and recover

```bash
sudo python3 tools/certificates.py status --store /etc/kemgate/pilot-certs
sudo python3 tools/certificates.py recover \
  --store /etc/kemgate/pilot-certs --container kemgate-pilot \
  --connect 127.0.0.1:8443 --server-name example.com
```

Use the same CA, network, health path/status and target identity as the interrupted
operation. Recovery restores the recorded previous release and verifies it before
clearing the marker. It runs only when explicitly invoked. A pending marker blocks
another rotation, including after SIGKILL or a host interruption. It also covers
interruption after successful reload but before transaction completion: recovery
deliberately returns to the previous pair.

If the container was replaced, trust inputs changed, the old certificate expired,
the filesystem is damaged, or rollback remains unhealthy, automatic recovery
cannot establish the expected state. Keep the marker and investigate using the
deployment's configuration and service controls. Routine rotation requires a
healthy old certificate; replacing an already expired certificate is a separate
recovery operation.

## Reproduce the lab

```bash
make bin/pqtls-healthcheck
sudo python3 tools/rotation_lab.py --image pq-tls:0.7.0
```

The lab uses disposable private CAs, private-key copies restricted to group 10001,
an internal Docker network, no published host ports, and unique container names.
It kills a disposable writer with SIGKILL after the journal/pointer switch and
verifies explicit recovery. It removes its own containers, network and temporary keys. Evidence is written
to `reports/rotation.json`, including tested-source/client hashes and image ID.
The published reference is [rotation.json](../reports/reference/rotation.json).
