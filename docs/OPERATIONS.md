# Controlled pilot operations

For the managed installer, lifecycle controller and checked runtime updates, use
[the pilot guide](PILOT.md). The commands below remain the lower-level static
configuration path. [Renewal/monitoring](RENEWAL.md) and [PKCS#11](PKCS11.md)
are separate optional workflows.

Start with `make build`, `make check`, `make doctor`, and `make lab` on a
development host. Use a test domain and a separately assigned listener before
routing live traffic. This guide describes a Linux pilot, not production acceptance.

## Choose the actual TLS termination point

Determine whether browsers reach your server, a CDN, or a load balancer.
Configure and test that endpoint. Choose `compat` for an initial mixed-client
website pilot. Use `strict` after confirming every required client supports
the hybrid. An origin policy does not alter an external CDN's TLS handshake.

## Generate and validate a configuration

From the repository directory, generate the config shown in the root README.
It listens on host loopback port 8443 and reaches a local application on 8080.
Paths in the generated config are paths **inside the container**.

Before running Nginx, provide:

- A real certificate chain valid for `example.com` and its matching private key.
- A read-only certificate/key mount. UID 10001 must be able to read each mounted
  file; a private key should have access restricted to that runtime identity.
  Review ownership/ACLs on dedicated copies; do not make a production key world-readable.
- An existing local application listening on the intended loopback address, or
  a remote HTTPS origin with its own CA, name, and group policy.

Assuming the generated config is `/tmp/kemgate-review.conf` and the certificate
files are in `/etc/pqtls/tls`, first validate it with the intended runtime:

```bash
docker run --rm --network host --read-only \
  --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --cpus 1 --pids-limit 64 \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777 \
  --mount type=bind,src=/tmp/kemgate-review.conf,dst=/etc/nginx/nginx.conf,readonly \
  --mount type=bind,src=/etc/pqtls/tls/fullchain.pem,dst=/etc/pqtls/tls/fullchain.pem,readonly \
  --mount type=bind,src=/etc/pqtls/tls/key.pem,dst=/etc/pqtls/tls/key.pem,readonly \
  pq-tls:0.7.0 -t
```

Then use the same arguments with `--name kemgate-pilot` and replace `-t` with
`-g 'daemon off;'` to run a foreground pilot. Linux host networking deliberately
makes host loopback reachable by the container; this is different from the lab's
internal Docker network. The example listener remains bound to `127.0.0.1`.
Avoid host networking for other topologies unless its trust implications are intended.

Test the running endpoint:

```bash
python3 pqtls.py probe \
  --connect 127.0.0.1:8443 --server-name example.com \
  --client-image pq-tls:0.7.0
```

Use the real domain for SNI and certificate name verification even when connecting
to a numeric IP. The probe does not disable certificate validation. Independently
check the application's responses, uploads, authentication, and client IP handling.

## Remote origin

Use `--upstream https://origin.internal:8443 --backend-name origin.internal
--backend-ca /etc/pqtls/tls/backend-ca.pem` and mount that CA file read-only.
The origin needs the hybrid group for the default strict backend policy.
If `--backend-profile compat` is explicitly chosen, record that the backend
can use classical TLS. Never describe that route as requiring PQ on every hop.

Plain HTTP to another container or another host is rejected. For separate
containers, use HTTPS and a private network. Container loopback cannot reach
a different container.

## Rollout, observability, and rollback

Keep the previous configuration and traffic route. Before increasing pilot
traffic, verify the actual group and certificate, client coverage, backend errors,
latency, resource limits, and application behavior. Compare `compat` and `strict`
on the clients that matter to your deployment.

The generated JSON access log includes TLS protocol/group/cipher, status,
duration, and request ID. It omits URL, authorization headers, cookies, and body.
Nginx error logs and application logs still need their own retention/access policy.
The benchmark/browser fixture's diagnostic response headers are not enabled
by the normal renderer.

Validate configuration changes with `nginx -t` in the same container/runtime
and then perform a controlled reload. The individual-file mounts above are a
static pilot example. For rotation, migrate to the dedicated directory store
and checked reload/rollback process in [certificate operations](CERTIFICATES.md).
The host certificate tool accepts renewed certificates. The optional pilot
controller delegates ACME renewal to Certbot and renders systemd timers.

Rollback means restoring the previous route and validated configuration/image.
Retain an approved image by digest. Do not silently relax a managed `strict`
policy in response to handshake failures; decide the policy change explicitly.
The tool does not install firewall rules, enable port 80 redirects, manage HSTS,
or install a host service supervisor. The managed pilot uses Docker restart
policy and explicit operator-installed timer templates.

## Minimal runtime

The image has no shell or package manager. Use direct commands such as
`docker exec kemgate-pilot nginx -t` and the external authenticated probe for
diagnostics. Changing executable dependencies requires a rebuild and renewed
filesystem, TLS, and image audits. Optional dynamic Nginx modules are absent.
The file provenance manifest is `/usr/share/kemgate/runtime-files.json`.
