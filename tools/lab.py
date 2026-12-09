#!/usr/bin/env python3
"""Run real TLS handshakes in disposable Docker containers without published ports."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls  # noqa: E402


def run(command, *, timeout=30):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{command[0]} failed: {result.stderr[-1800:]}")
    return result.stdout.strip()


def issue_certificates(directory):
    def openssl(*args):
        return run(["openssl", *map(str, args)])

    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "2", "-subj", "/CN=PQ TLS disposable test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", directory / "ca.key", "-out", directory / "ca.pem")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "2", "-subj", "/CN=Untrusted disposable CA",
            "-keyout", directory / "wrong-ca.key", "-out", directory / "wrong-ca.pem")
    for role, name, issuer in (("gateway", "pqtls.test", "ca"),
                               ("origin", "origin.pqtls.test", "ca"),
                               ("untrusted", "pqtls.test", "wrong-ca")):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-subj", f"/CN={name}", "-keyout", directory / f"{role}.key",
                "-out", directory / f"{role}.csr")
        ext = directory / f"{role}.ext"
        ext.write_text(f"subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", directory / f"{role}.csr",
                "-CA", directory / f"{issuer}.pem", "-CAkey", directory / f"{issuer}.key",
                "-CAcreateserial", "-days", "2", "-extfile", ext,
                "-out", directory / f"{role}.pem")
    # The parent directory is 0700. Only these individual files are mounted;
    # the CA private key is never mounted or included in a report or package.
    for name in ("gateway.key", "origin.key", "untrusted.key", "gateway.pem", "origin.pem",
                 "untrusted.pem", "ca.pem", "wrong-ca.pem"):
        (directory / name).chmod(0o444)


def origin_config(groups=pqtls.PQ_GROUP):
    return pqtls.nginx_base(f"""
    server {{
        listen 8443 ssl;
        server_name origin.pqtls.test;
        ssl_certificate /certs/server.pem;
        ssl_certificate_key /certs/server.key;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve {groups};
        ssl_session_tickets off;
        ssl_session_cache off;
        location / {{
            default_type application/json;
            return 200 '{{"service":"pqtls-test-backend","protocol":"$ssl_protocol","group":"$ssl_curve","forwarded_for":"$http_x_forwarded_for","forwarded_proto":"$http_x_forwarded_proto"}}';
        }}
    }}"""
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/lab.json")
    args = parser.parse_args()
    runtime = ROOT / ".runtime"
    runtime.mkdir(exist_ok=True, mode=0o700)
    prefix = "pqtls-lab-" + uuid.uuid4().hex[:12]
    network = prefix + "-net"
    created = []
    network_created = False
    checks = []
    tested_files = ("pqtls.py", "tools/lab.py", "tests/test_security.py", "Dockerfile", "sources.lock.json",
                    "tools/build_rootfs.py", "tests/test_runtime.py")
    report = {"version": pqtls.VERSION, "timestamp": datetime.now(timezone.utc).isoformat(),
              "image": args.image, "checks": checks,
              "tested_sources": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                 for name in tested_files}}

    def record(name, passed, **evidence):
        checks.append({"name": name, "passed": bool(passed), **evidence})
        print(f"{'PASS' if passed else 'FAIL'} {name}", flush=True)

    try:
        tested_image = run(["docker", "image", "inspect", "--format", "{{.Id}}", args.image])
        report["image_id"] = tested_image
        report["client"] = pqtls.doctor(image=tested_image)
        if not report["client"]["supports_hybrid_group"]:
            raise RuntimeError("The image client does not support the PQ group")
        version = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint",
                                  "nginx", tested_image, "-V"], capture_output=True, text=True, timeout=15)
        report["nginx"] = (version.stdout + version.stderr).strip()
        with tempfile.TemporaryDirectory(prefix=prefix, dir=runtime) as temp:
            directory = Path(temp)
            issue_certificates(directory)
            origin_path = directory / "origin.conf"
            origin_path.write_text(origin_config())
            origin_name = prefix + "-origin"

            def gateway_config(profile, ca="/certs/ca.pem", backend_name="origin.pqtls.test"):
                return pqtls.render_gateway(
                    server_name="pqtls.test", listen="0.0.0.0:8443",
                    cert="/certs/server.pem", key="/certs/server.key",
                    backend=f"https://{origin_name}:8443", profile=profile,
                    backend_name=backend_name, backend_ca=ca,
                )

            configs = {}
            for profile in ("compat", "strict"):
                configs[profile] = directory / f"{profile}.conf"
                configs[profile].write_text(gateway_config(profile))
            for path in [origin_path, *configs.values()]:
                path.chmod(0o444)
            run(["docker", "network", "create", "--internal", "--label", "pqtls.lab=true", network])
            network_created = True

            def container(name, config, role):
                command = [
                    "docker", "run", "--pull", "never", "-d", "--name", name, "--label", "pqtls.lab=true",
                    "--network", network, "--read-only", "--user", "10001:10001",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--memory", "128m", "--cpus", "0.5", "--pids-limit", "64",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777",
                ]
                mounts = {config: "/etc/nginx/nginx.conf",
                          directory / f"{role}.pem": "/certs/server.pem",
                          directory / f"{role}.key": "/certs/server.key",
                          directory / "ca.pem": "/certs/ca.pem",
                          directory / "wrong-ca.pem": "/certs/wrong-ca.pem"}
                for source, target in mounts.items():
                    command += ["--mount", f"type=bind,src={source},dst={target},readonly"]
                # Track the chosen unique name before starting, including partial failures.
                created.append(name)
                command += [tested_image]
                run(command)
                details = json.loads(run(["docker", "inspect", name]))[0]
                if not details["State"]["Running"]:
                    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=10)
                    raise RuntimeError(f"Lab container stopped: {(logs.stdout + logs.stderr)[-2000:]}")
                port_map = details["NetworkSettings"]["Ports"]
                if any(port_map.values()):
                    raise RuntimeError("Lab must not publish host ports")
                return name + ":8443"

            container(origin_name, origin_path, "origin")
            targets = {profile: container(prefix + "-" + profile, configs[profile], "gateway")
                       for profile in ("compat", "strict")}

            def check_probe(profile, **kwargs):
                ca_file = kwargs.pop("ca_file", directory / "ca.pem")
                server_name = kwargs.pop("server_name", "pqtls.test")
                return pqtls.probe(connect=targets[profile], server_name=server_name,
                                   ca_file=ca_file, image=tested_image, network=network, **kwargs)

            def backend_evidence(result):
                match = re.search(r'\{"service":"pqtls-test-backend"[^\r\n]*?\}', result.stdout)
                return json.loads(match.group(0)) if match else {}

            for profile in ("compat", "strict"):
                observed, result = check_probe(profile)
                back = backend_evidence(result)
                record(f"{profile}: PQ exchange and HTTP response on both TLS hops",
                       observed["pq_key_exchange_verified"] and observed["http_status"] == 200
                       and back.get("protocol") == "TLSv1.3" and back.get("group") == pqtls.PQ_GROUP,
                       frontend=observed, backend=back)

            observed, _ = check_probe("compat", group="X25519")
            record("compat: classical TLS 1.3 fallback is explicit and not reported as PQ",
                   observed["certificate_verified"] and observed["http_status"] == 200
                   and observed["group"] == "X25519" and not observed["pq_key_exchange_verified"],
                   frontend=observed)
            # TLS 1.2 also uses supported_groups to constrain the ECDSA
            # certificate curve; the test certificate uses P-256.
            observed, _ = check_probe("compat", group="P-256", tls="1.2")
            record("compat: TLS 1.2 client remains usable and is not reported as PQ",
                   observed["certificate_verified"] and observed["http_status"] == 200
                   and observed["protocol"] == "TLSv1.2" and not observed["pq_key_exchange_verified"],
                   frontend=observed)
            for tls in ("1.3", "1.2"):
                observed, _ = check_probe("strict", group="P-256" if tls == "1.2" else "X25519", tls=tls)
                record(f"strict: rejects classical-only TLS {tls}",
                       observed["exit_code"] != 0 and observed["http_status"] is None,
                       frontend=observed)
            observed, result = check_probe("strict", server_name="unknown.pqtls.test")
            record("unknown SNI is rejected during handshake",
                   observed["exit_code"] != 0 and "unrecognized name" in result.stderr.lower(),
                   frontend=observed)
            observed, _ = check_probe("strict", ca_file=directory / "wrong-ca.pem")
            record("client rejects an untrusted frontend certificate",
                   observed["exit_code"] != 0 and not observed["certificate_verified"]
                   and observed["http_status"] is None, frontend=observed)
            bad_name = pqtls.run_openssl([
                "s_client", "-connect", targets["strict"], "-servername", "pqtls.test",
                "-verify_hostname", "wrong.pqtls.test", "-verify_return_error",
                "-tls1_3", "-groups", pqtls.PQ_GROUP,
            ], image=tested_image, ca_file=directory / "ca.pem", data="", network=network)
            record("client verifies the certificate hostname",
                   bad_name.returncode != 0 and "hostname mismatch" in bad_name.stderr.lower())
            observed, result = check_probe("strict", extra_headers={
                "X-Forwarded-For": "203.0.113.77", "X-Forwarded-Proto": "http",
                "Forwarded": "for=203.0.113.77;proto=http",
            })
            back = backend_evidence(result)
            record("gateway replaces untrusted forwarding headers",
                   observed["http_status"] == 200 and back.get("forwarded_for")
                   and back["forwarded_for"] != "203.0.113.77"
                   and back.get("forwarded_proto") == "https", backend=back)

            def reload_config(name, path, text, expected):
                path.chmod(0o644)
                path.write_text(text)
                path.chmod(0o444)
                run(["docker", "exec", name, "nginx", "-t"])
                run(["docker", "exec", name, "nginx", "-s", "reload"])
                deadline = time.monotonic() + 8
                while True:
                    observed, result = check_probe("strict")
                    if observed["http_status"] == expected or time.monotonic() >= deadline:
                        return observed, result
                    time.sleep(0.15)

            observed, _ = reload_config(origin_name, origin_path, origin_config("X25519"), 502)
            record("backend without PQ support fails closed with HTTP 502",
                   observed["pq_key_exchange_verified"] and observed["http_status"] == 502,
                   frontend=observed)
            observed, _ = reload_config(origin_name, origin_path, origin_config(), 200)
            record("backend recovers after PQ support is restored", observed["http_status"] == 200)
            strict_name = prefix + "-strict"
            observed, _ = reload_config(strict_name, configs["strict"],
                                        gateway_config("strict", ca="/certs/wrong-ca.pem"), 502)
            record("gateway rejects an untrusted backend certificate", observed["http_status"] == 502)
            observed, _ = reload_config(strict_name, configs["strict"], gateway_config("strict"), 200)
            record("backend trust restores after correcting the CA", observed["http_status"] == 200)
            observed, _ = reload_config(strict_name, configs["strict"],
                                        gateway_config("strict", backend_name="wrong.pqtls.test"), 502)
            record("gateway verifies the backend certificate hostname", observed["http_status"] == 502)
            observed, _ = reload_config(strict_name, configs["strict"], gateway_config("strict"), 200)
            record("valid gateway configuration restores service", observed["http_status"] == 200)

    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = str(exc) or "Interrupted"
        print(f"LAB ERROR: {exc}", file=sys.stderr, flush=True)
    finally:
        cleanup_errors = []
        for name in reversed(created):
            try:
                result = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=20)
                if result.returncode and "No such container" not in result.stderr:
                    cleanup_errors.append(name)
            except (OSError, subprocess.SubprocessError):
                cleanup_errors.append(name)
        if network_created:
            try:
                result = subprocess.run(["docker", "network", "rm", network], capture_output=True, text=True, timeout=20)
                if result.returncode:
                    cleanup_errors.append(network)
            except (OSError, subprocess.SubprocessError):
                cleanup_errors.append(network)
        report["cleanup_ok"] = not cleanup_errors
        report["cleanup_errors"] = cleanup_errors
        report["passed"] = bool(checks) and all(check["passed"] for check in checks) and not report.get("error") and not cleanup_errors
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"Report: {args.report}", flush=True)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
