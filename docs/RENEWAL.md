# Certificate renewal and alerting

ACME issuance stays with the official Certbot client and the chosen CA/challenge
plugin. KEMGate validates and deploys the resulting credential with verified
rollback. It is not a new ACME implementation. Initial issuance, domain control,
DNS credentials, CA account terms and public-network challenge reachability are
configured locally by the operator. They are not available in the disposable lab;
no live public-CA issuance is claimed.

## Connect an existing Certbot lineage

In the protected pilot JSON, set `credentials.cert` to the exact approved
`/etc/letsencrypt/live/example.com/fullchain.pem`, `credentials.key` to the same
lineage's `privkey.pem`, and add:

```json
"renewal": {"lineage": "/etc/letsencrypt/live/example.com"}
```

Do this **before** pilot installation because configuration is bound to the
installed deployment. For private ACME CAs add the approved frontend trust roots.
Never treat a renewed chain's bundled root as newly trusted.

Two alternatives are supported; enable one renewal scheduler, avoiding duplicate
jobs for the same lineage:

- Use your existing Certbot renewal service and an explicitly configured deploy
  hook: `/usr/bin/python3 /opt/kemgate/tools/operations.py deploy-hook --config
  /etc/kemgate/pilot.json`. Replace paths with your installed checkout. The hook
  checks `RENEWED_LINEAGE` and `RENEWED_DOMAINS` against the protected config and
  reads only the configured source paths. It rejects a foreign lineage before
  accessing key material.
- Use KEMGate's `renew` command and rendered timer. It invokes the installed
  Certbot for that exact cert-name/config-directory, disables directory and
  pre/post/deploy shell hooks for this invocation, then performs checked rotation.
  Certbot exit0 may mean the certificate was not due; the rotation becomes an
  authenticated no-op. No runtime policy is relaxed on issuance or reload failure.

```bash
sudo python3 tools/operations.py renew --config /etc/kemgate/pilot.json
sudo python3 tools/operations.py systemd --config /etc/kemgate/pilot.json \
  --output /etc/kemgate/reviewed-units
# Review generated files; then install only the intended pilot units.
sudo cp /etc/kemgate/reviewed-units/kemgate-pilot-*.service /etc/systemd/system/
sudo cp /etc/kemgate/reviewed-units/kemgate-pilot-*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kemgate-pilot-monitor.timer kemgate-pilot-renew.timer
```

The command only renders units; these installation/enabling commands are operator
steps for the actual pilot. The renewal timer runs at 03:00/15:00 server local
time plus up to one hour random delay. The monitor runs every five minutes.
Test ACME challenges using Certbot's supported dry-run against its staging CA
before enabling renewal. Do not deploy staging/untrusted certificates into the
real pilot. Do not enable Certbot's `--run-deploy-hooks` for that staging exercise.

PKCS#11 certificate renewal uses its token key reference, not a file-key Certbot
lineage. A CA/ACME client capable of CSR issuance for a nonexportable key must
provision the certificate, then call the PKCS#11 rotation CLI. Automated hardware
ACME enrolment and vendor-container renewal are not implemented here.

## Observe expiry and failures

```bash
sudo python3 tools/operations.py monitor --config /etc/kemgate/pilot.json \
  --metrics /var/lib/kemgate/pilot/kemgate.prom --warning-days 21
```

The monitor checks the store and the actual running image/configuration, performs
fresh authenticated hybrid TLS/HTTP, inspects the earliest certificate-chain
expiry and detects pending recovery/renewal failures. It returns nonzero on an
alert condition. Metrics are replaced atomically in an operator-owned directory;
no private key or PIN enters them.

Configure node_exporter's textfile collector for that directory, granting only
required traversal/read access. Use [the supplied Prometheus rules](../integrations/prometheus/kemgate.rules.yml)
with your existing Alertmanager routing. No email/webhook is sent by KEMGate.
Adjust the expected pilot label in the missing-series rule and validate rules
with your installed `promtool check rules` before loading. Monitor exporter
scrape/textfile errors too: a completely missing first sample cannot produce its
own stale timestamp. The rules include expiry, endpoint failure, stale/missing
checks, renewal failure and pending recovery.

Sources: [Certbot renewal/deploy hooks](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates),
[node_exporter textfile collector](https://github.com/prometheus/node_exporter#textfile-collector).
