#!/usr/bin/env python3
"""Exercise real certificate rotation, live connections, rollback and recovery."""

import argparse
import hashlib
import http.client
import json
import os
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import certificates as certificates
from lab import issue_certificates, origin_config, run
from authority_fixture import create as external_authority

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls  # noqa: E402


def replacement(directory):
    run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-subj", "/CN=pqtls.test", "-keyout", str(directory / "next.key"),
         "-out", str(directory / "next.csr")])
    for role, days in (("next", "2"), ("expired", "-1")):
        run(["openssl", "x509", "-req", "-in", str(directory / "next.csr"),
             "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key"),
             "-CAcreateserial", "-days", days, "-extfile", str(directory / "gateway.ext"),
             "-out", str(directory / f"{role}.pem")])


def write_config(path, value):
    # Keep the inode for the read-only single config bind mount.
    if path.exists():
        path.chmod(0o600)
    path.write_text(value)
    path.chmod(0o444)


class Stream:
    """One verified hybrid OpenSSL connection kept open across the reload."""
    def __init__(self, command, error_path):
        self.errors = error_path.open("wb")
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors)
        self.buffer = b""

    def receive(self, deadline):
        if time.monotonic() >= deadline or not select.select([self.process.stdout], [], [], 0.1)[0]:
            if time.monotonic() >= deadline:
                raise RuntimeError("Active TLS request timed out")
            return
        data = os.read(self.process.stdout.fileno(), 65536)
        if not data or len(self.buffer) + len(data) > 131072:
            raise RuntimeError("Active TLS stream closed or exceeded response limit")
        self.buffer += data

    def begin(self):
        self.process.stdin.write(b"GET /slow HTTP/1.1\r\nHost: pqtls.test\r\nConnection: close\r\n\r\n")
        self.process.stdin.flush()
        deadline = time.monotonic() + 8
        while b"\r\n\r\n" not in self.buffer:
            self.receive(deadline)
        header, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
        lines = header.decode("ascii").split("\r\n")
        fields = {key.lower(): value.strip() for key, value in (line.split(":", 1) for line in lines[1:])}
        self.size = int(fields["content-length"])
        if not 0 <= self.size <= 65536:
            raise RuntimeError("Active TLS response body too large")
        return {"status": int(lines[0].split()[1]), "connection": fields["x-lab-connection"],
                "connection_requests": int(fields["x-lab-requests"]), "group": fields["x-lab-group"],
                "body_expected_bytes": self.size, "body_buffered_bytes": len(self.buffer)}

    def finish(self):
        deadline = time.monotonic() + 20
        while len(self.buffer) < self.size:
            self.receive(deadline)
        return {"body_bytes": self.size, "body_sha256": hashlib.sha256(self.buffer[:self.size]).hexdigest()}

    def close(self):
        if self.process.stdin:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.process.stdout.close()
        self.errors.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--client", type=Path, default=ROOT / "bin/pqtls-healthcheck")
    parser.add_argument("--report", type=Path, default=ROOT / "reports/rotation.json")
    args = parser.parse_args()
    runtime = ROOT / ".runtime"
    runtime.mkdir(exist_ok=True, mode=0o700)
    prefix = "kemgate-rotation-" + uuid.uuid4().hex[:12]
    network = prefix + "-net"
    names, checks, cleanup_errors = [], [], []
    network_created = False
    stream = None
    observer = None
    stop = threading.Event()
    temp = tempfile.TemporaryDirectory(prefix=prefix, dir=runtime)
    directory = Path(temp.name)
    report = {"version": pqtls.VERSION, "timestamp": datetime.now(timezone.utc).isoformat(),
              "image": args.image, "checks": checks,
              "client_sha256": hashlib.sha256(args.client.read_bytes()).hexdigest(),
              "tested_sources": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                 for name in certificates.SOURCE_FILES}}

    def record(name, passed, **details):
        checks.append({"name": name, "passed": bool(passed), **details})
        print(f"{'PASS' if passed else 'FAIL'} {name}", flush=True)
        if not passed:
            raise RuntimeError(name)

    try:
        image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", args.image])
        report["image_id"] = image_id
        issue_certificates(directory)
        replacement(directory)
        store = certificates.Store(directory / "store")

        def cli(operation, *, cert="gateway", key=None, extra=(), expected=0):
            command = [sys.executable, str(ROOT / "tools/certificates.py"), operation,
                       "--store", str(store.path)]
            if operation != "status":
                command += ["--server-name", "pqtls.test", "--ca-file", str(directory / "ca.pem")]
            if operation in {"init", "rotate"}:
                command += ["--cert", str(directory / f"{cert}.pem"),
                            "--key", str(directory / f"{key or cert}.key"), "--min-valid-seconds", "3600"]
            if operation in {"rotate", "recover"}:
                command += ["--container", prefix + "-gateway", "--connect", prefix + "-gateway:8443",
                            "--network", network, "--client", str(args.client), "--timeout", "15"]
            result = subprocess.run(command + list(extra), capture_output=True, text=True, timeout=60)
            if result.returncode != expected:
                raise RuntimeError(f"Certificate CLI {operation} failed: {result.stdout[-1800:]} {result.stderr[-500:]}")
            return json.loads(result.stdout)

        initialized = cli("init")
        record("validated initial pair installed with restricted private-key permissions",
               initialized["passed"] and (store.release(store.current()) / "privkey.pem").stat().st_mode & 0o777 == 0o440)
        origin_path, config_path = directory / "origin.conf", directory / "gateway.conf"
        origin_text = origin_config().replace('"forwarded_for":', '"frontend_group":"$http_x_pqtls_group","forwarded_for":')
        config_text = pqtls.render_gateway(server_name="pqtls.test", listen="0.0.0.0:8443",
                    cert="/certs/current/fullchain.pem", key="/certs/current/privkey.pem",
                    backend=f"https://{prefix}-origin:8443", backend_name="origin.pqtls.test",
                    backend_ca="/origin-ca.pem", profile="compat")
        config_text = config_text.replace("        server_name pqtls.test;", """        server_name pqtls.test;
        add_header X-Lab-Connection $connection always;
        add_header X-Lab-Requests $connection_requests always;
        add_header X-Lab-Group $ssl_curve always;""")
        slow_body = "A" * 16384
        slow_path = directory / "slow.txt"
        slow_path.write_text(slow_body)
        slow_path.chmod(0o444)
        config_text = config_text.replace("        location / {", '''        location = /slow {
            default_type text/plain;
            limit_rate 2k;
            alias /slow.txt;
        }
        location / {''')
        write_config(origin_path, origin_text)
        write_config(config_path, config_text)
        run(["docker", "network", "create", "--internal", "--label", "kemgate.rotation=true", network])
        network_created = True

        def start(name, config, mounts):
            command = ["docker", "run", "--pull", "never", "-d", "--name", name,
                       "--label", "kemgate.rotation=true", "--network", network, "--read-only",
                       "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--memory", "128m", "--cpus", "0.5", "--pids-limit", "64",
                       "--log-opt", "max-size=2m", "--log-opt", "max-file=1",
                       "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777"]
            for source, target in {config: "/etc/nginx/nginx.conf", **mounts}.items():
                command += ["--mount", f"type=bind,src={source},dst={target},readonly"]
            names.append(name)
            run(command + [image_id])
            details = json.loads(run(["docker", "inspect", name]))[0]
            if not details["State"]["Running"]:
                raise RuntimeError("Rotation lab container stopped: " + run(["docker", "logs", name])[-1800:])
            if any(details["NetworkSettings"]["Ports"].values()):
                raise RuntimeError("Rotation lab container published ports")
            return details

        start(prefix + "-origin", origin_path, {directory / "origin.pem": "/certs/server.pem",
                                               directory / "origin.key": "/certs/server.key"})
        details = start(prefix + "-gateway", config_path,
                        {store.path: "/certs", directory / "ca.pem": "/origin-ca.pem", slow_path: "/slow.txt"})

        def adapter(cls=certificates.Nginx):
            return cls(store, container=prefix + "-gateway", connect=prefix + "-gateway:8443",
                       server_name="pqtls.test", ca_file=directory / "ca.pem", network=network,
                       client=args.client, timeout=8)

        active = adapter()
        context = active.preflight()
        initial = store.metadata(store.current())
        record("baseline validates certificate, hostname, hybrid group and HTTP on one connection",
               active.health(initial["certificate_sha256"])["passed"])

        stream_name = prefix + "-stream"
        names.append(stream_name)
        stream = Stream(["docker", "run", "--rm", "--pull", "never", "-i", "--name", stream_name,
                         "--network", network, "--read-only", "--user", "10001:10001",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--memory", "128m", "--cpus", "0.5", "--pids-limit", "32",
                         "--mount", f"type=bind,src={directory / 'ca.pem'},dst=/ca.pem,readonly",
                         "--entrypoint", "openssl", image_id, "s_client", "-connect", prefix + "-gateway:8443",
                         "-servername", "pqtls.test", "-verify_hostname", "pqtls.test", "-verify_return_error",
                         "-tls1_3", "-groups", pqtls.PQ_GROUP, "-CAfile", "/ca.pem", "-quiet", "-ign_eof"],
                        directory / "stream.stderr")
        before = stream.begin()

        samples = []
        address = details["NetworkSettings"]["Networks"][network]["IPAddress"]
        def observe():
            ctx = ssl.create_default_context(cafile=str(directory / "ca.pem"))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            while len(samples) < 400 and (not stop.is_set() or len(samples) < 20):
                try:
                    with socket.create_connection((address, 8443), timeout=3) as raw:
                        with ctx.wrap_socket(raw, server_hostname="pqtls.test") as sock:
                            sock.sendall(b"GET / HTTP/1.1\r\nHost: pqtls.test\r\nConnection: close\r\n\r\n")
                            response = http.client.HTTPResponse(sock)
                            response.begin()
                            body = response.read(65537)
                            samples.append({"passed": response.status == 200 and len(body) <= 65536,
                                            "http_status": response.status,
                                            "certificate_sha256": hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()})
                except Exception as exc:
                    samples.append({"passed": False, "error": type(exc).__name__})
                stop.wait(0.05)
        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        rotated = cli("rotate", cert="next")
        stop.set()
        observer.join(timeout=15)
        current = store.current()
        metadata = store.metadata(current)
        record("new certificate and key activate after authenticated health confirmation",
               rotated["passed"] and rotated["key_changed"]
               and rotated["health"]["certificate_sha256"] == metadata["certificate_sha256"]
               and initial["certificate_sha256"] != metadata["certificate_sha256"], health=rotated["health"])
        after = stream.finish()
        record("active verified hybrid request completes across graceful reload",
               before["status"] == 200 and before["connection_requests"] == 1
               and before["body_buffered_bytes"] < before["body_expected_bytes"]
               and before["group"] == pqtls.PQ_GROUP
               and after["body_bytes"] == len(slow_body)
               and after["body_sha256"] == hashlib.sha256(slow_body.encode()).hexdigest(),
               before=before, after=after)
        allowed = {initial["certificate_sha256"], metadata["certificate_sha256"]}
        record("sampled fresh TLS connections remain authenticated and HTTP-healthy during rotation",
               not observer.is_alive() and len(samples) >= 20
               and all(sample["passed"] and sample["certificate_sha256"] in allowed for sample in samples)
               and {sample["certificate_sha256"] for sample in samples} == allowed,
               samples=samples, note="Native host TLS compatibility sampler; not a PQ or zero-downtime guarantee")
        repeated = cli("rotate", cert="next")
        record("repeated active pair is a healthy no-op", repeated["passed"] and repeated["changed"] is False
               and store.current() == current and store.journal() is None)

        for label, cert, key, extra in (
            ("mismatched key", "gateway", "origin", ()),
            ("wrong hostname", "origin", "origin", ()),
            ("untrusted issuer", "untrusted", "untrusted", ()),
            ("expired certificate", "expired", "next", ()),
            ("insufficient remaining lifetime", "gateway", "gateway", ("--min-valid-seconds", str(3 * 86400))),
        ):
            rejected = cli("rotate", cert=cert, key=key, extra=extra, expected=2)
            record("rejects " + label + " before changing active files",
                   not rejected["passed"] and store.current() == current and store.journal() is None)

        cert, key = (directory / "gateway.pem").read_bytes(), (directory / "gateway.key").read_bytes()
        class BadReload(certificates.Nginx):
            calls = 0
            def reload(self):
                self.calls += 1
                write_config(config_path, config_text + "\ninvalid_rotation_test_directive;\n" if self.calls == 1 else config_text)
                super().reload()

        class BadHTTP(certificates.Nginx):
            calls = 0
            def reload(self):
                self.calls += 1
                write_config(origin_path, origin_text.replace("return 200", "return 503") if self.calls == 1 else origin_text)
                run(["docker", "exec", prefix + "-origin", "nginx", "-t"])
                run(["docker", "exec", prefix + "-origin", "nginx", "-s", "reload"])
                super().reload()

        for cls, label in ((BadReload, "Nginx validation failure"), (BadHTTP, "real HTTP 503 after reload")):
            active = adapter(cls)
            context = active.preflight()
            with store.locked():
                try:
                    certificates.rotate(store, active, context, cert, key, initial)
                except certificates.RotationError as exc:
                    record("automatic rollback after " + label,
                           exc.rollback_verified and store.current() == current and store.journal() is None,
                           restored_health=active.health(metadata["certificate_sha256"]))
                else:
                    record("automatic rollback after " + label, False)

        active = adapter()
        context = active.preflight()
        # Kill a separate writer while it holds the lock, after its fsynced
        # journal/pointer switch, to exercise actual abrupt-process recovery.
        crash_script = '''import json, os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import certificates as c
store = c.Store(sys.argv[2])
with store.locked():
    previous = store.current()
    candidate = store.stage(c.read_pem(sys.argv[3]), c.read_pem(sys.argv[4]), json.loads(sys.argv[5]))
    store.journal({"previous": previous, "candidate": candidate, "context": json.loads(sys.argv[6])})
    store.select(candidate)
    key = store.release(candidate) / "privkey.pem"
    key.chmod(0o640)
    key.write_bytes(b"not a private key\\n")
    os.kill(os.getpid(), signal.SIGKILL)
'''
        crashed = subprocess.run([sys.executable, "-", str(ROOT / "tools"), str(store.path),
                                  str(directory / "gateway.pem"), str(directory / "gateway.key"),
                                  json.dumps(initial), json.dumps(context)], input=crash_script,
                                 capture_output=True, text=True, timeout=15)
        if crashed.returncode != -signal.SIGKILL or store.journal() is None:
            raise RuntimeError("Abrupt-process fault injection did not reach the pending state")
        recovered = cli("recover")
        record("SIGKILL transaction recovers even when selected candidate fails nginx -t",
               recovered["recovered"] and store.current() == current and store.journal() is None,
               writer_exit_code=crashed.returncode, health=recovered["health"])

        # The same adapter/health policy works with a mandatory-PQ frontend.
        strict_text = config_text.replace("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;")
        strict_text = strict_text.replace(pqtls.PROFILES["compat"]["groups"], pqtls.PQ_GROUP)
        write_config(config_path, strict_text)
        run(["docker", "exec", prefix + "-gateway", "nginx", "-t"])
        run(["docker", "exec", prefix + "-gateway", "nginx", "-s", "reload"])
        strict_rotation = cli("rotate", cert="gateway")
        current = store.current()
        record("strict frontend rotates with the same verified hybrid health policy",
               strict_rotation["passed"] and strict_rotation["health"]["group"] == pqtls.PQ_GROUP
               and strict_rotation["health"]["consecutive_confirmations"] == 3,
               health=strict_rotation["health"])

        external = directory / "external"
        external_authority(external)
        trust = directory / "combined-roots.pem"
        trust.write_bytes((directory / "ca.pem").read_bytes() + (external / "root.pem").read_bytes())
        trust.chmod(0o444)
        (external / "root.pem").chmod(0o444)
        import_command = [sys.executable, str(ROOT / "tools/certificates.py"), "rotate",
                          "--store", str(store.path), "--container", prefix + "-gateway",
                          "--connect", prefix + "-gateway:8443", "--server-name", "pqtls.test",
                          "--network", network, "--client", str(args.client), "--min-valid-seconds", "3600",
                          "--ca-file", str(trust), "--pkcs12", str(external / "server.pfx")]
        def import_cli(extra, expected):
            result = subprocess.run(import_command + extra, capture_output=True, text=True, timeout=60)
            if result.returncode != expected:
                raise RuntimeError("External authority CLI import failed: " + result.stdout[-1600:])
            return json.loads(result.stdout)
        wrong_password = external / "wrong-password.txt"
        wrong_password.write_bytes(b"incorrect-disposable-password\n")
        wrong_password.chmod(0o600)
        rejected = import_cli(["--password-file", str(wrong_password)], 2)
        record("incorrect PFX password leaves the active release unchanged",
               not rejected["passed"] and store.current() == current and store.journal() is None)
        imported = import_cli(["--password-file", str(external / "password.txt")], 0)
        current = store.current()
        external_probe = certificates.Nginx(store, container=prefix + "-gateway", connect=prefix + "-gateway:8443",
                                             server_name="pqtls.test", ca_file=external / "root.pem",
                                             network=network, client=args.client)
        external_probe.preflight()
        health = external_probe.health(store.metadata(current)["certificate_sha256"])
        record("external RSA PFX installs a complete chain verified using the root only",
               imported["passed"] and health["passed"] and store.metadata(current)["chain_certificates"] == 2,
               health=health, source="disposable external root -> issuing CA -> RSA server")
        missing_chain = [sys.executable, str(ROOT / "tools/certificates.py"), "rotate",
                         "--store", str(store.path), "--container", prefix + "-gateway",
                         "--connect", prefix + "-gateway:8443", "--server-name", "pqtls.test",
                         "--network", network, "--client", str(args.client), "--min-valid-seconds", "3600",
                         "--cert", str(external / "server.cer"), "--key", str(external / "server.der.key"),
                         "--ca-file", str(external / "root.cer")]
        rejected = subprocess.run(missing_chain, capture_output=True, text=True, timeout=30)
        record("missing intermediate rejects import before changing files",
               rejected.returncode == 2 and not json.loads(rejected.stdout)["passed"]
               and store.current() == current and store.journal() is None)

        # A separate service demonstrates rejection of the old individual-file mount topology.
        legacy = prefix + "-legacy"
        start(legacy, config_path, {store.release(current) / "fullchain.pem": "/certs/current/fullchain.pem",
                                  store.release(current) / "privkey.pem": "/certs/current/privkey.pem",
                                  directory / "ca.pem": "/origin-ca.pem", slow_path: "/slow.txt"})
        rejected = certificates.Nginx(store, container=legacy, connect=legacy + ":8443", server_name="pqtls.test",
                                      ca_file=directory / "ca.pem", network=network, client=args.client)
        try:
            rejected.preflight()
        except ValueError:
            record("adapter rejects individual certificate/key bind mounts", True)
        else:
            record("adapter rejects individual certificate/key bind mounts", False)
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = str(exc) or "Interrupted"
        print("ROTATION LAB ERROR: " + report["error"], file=sys.stderr, flush=True)
    finally:
        stop.set()
        if observer:
            observer.join(timeout=10)
            if observer.is_alive():
                cleanup_errors.append("availability observer")
        for name in reversed(names):
            try:
                result = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=15)
                if result.returncode and "No such container" not in result.stderr:
                    cleanup_errors.append(name)
            except (OSError, subprocess.SubprocessError):
                cleanup_errors.append(name)
        if stream:
            stream.close()
        if network_created:
            try:
                run(["docker", "network", "rm", network])
            except (OSError, RuntimeError, subprocess.SubprocessError):
                cleanup_errors.append(network)
        temp.cleanup()
        report["cleanup_ok"] = not cleanup_errors
        report["cleanup_errors"] = cleanup_errors
        report["passed"] = bool(checks) and all(check["passed"] for check in checks) and not report.get("error") and not cleanup_errors
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    print("Report: " + str(args.report), flush=True)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
