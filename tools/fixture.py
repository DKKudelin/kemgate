"""Disposable containers shared by performance and browser experiments."""

import json
import subprocess
import tempfile
import uuid
from pathlib import Path

import pqtls
from lab import issue_certificates, origin_config, run

ROOT = Path(__file__).resolve().parents[1]


class Stack:
    def __init__(self, image, *, close_backend=False, include_untrusted=False):
        self.image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image])
        self.image = image
        self.prefix = "pqtls-exp-" + uuid.uuid4().hex[:12]
        self.network = self.prefix + "-net"
        self.names = []
        self.targets = {}
        self.details = {}
        self.cleanup_errors = []
        self.network_created = False
        self.temp = None
        self.close_backend = close_backend
        self.include_untrusted = include_untrusted

    def __enter__(self):
        runtime = ROOT / ".runtime"
        runtime.mkdir(mode=0o700, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix=self.prefix, dir=runtime)
        self.directory = Path(self.temp.name)
        try:
            issue_certificates(self.directory)
            run(["docker", "network", "create", "--internal", "--label", "pqtls.experiment=true", self.network])
            self.network_created = True
            origin = self.prefix + "-origin"
            observed_origin = origin_config().replace(
                '"forwarded_for":',
                '"connection_requests":$connection_requests,"session_reused":"$ssl_session_reused","forwarded_for":',
            )
            self.start(origin, observed_origin, "origin")
            self.origin_name = origin
            if self.include_untrusted:
                self.untrusted_name = self.prefix + "-untrusted"
                self.start(self.untrusted_name, origin_config(), "untrusted")
            for profile in ("compat", "strict"):
                name = self.prefix + "-" + profile
                config = pqtls.render_gateway(
                    server_name="pqtls.test", listen="0.0.0.0:8443",
                    cert="/certs/server.pem", key="/certs/server.key",
                    backend=f"https://{origin}:8443", profile=profile,
                    backend_name="origin.pqtls.test", backend_ca="/certs/ca.pem",
                )
                # Instrumentation exists only in temporary test configurations.
                config = config.replace("        server_name pqtls.test;", """        server_name pqtls.test;
        add_header X-PQTLS-Frontend-Group $ssl_curve always;
        add_header X-PQTLS-Frontend-Protocol $ssl_protocol always;""")
                if self.close_backend:
                    config = config.replace('proxy_set_header Connection "";', 'proxy_set_header Connection close;')
                self.start(name, config, "gateway")
                self.targets[profile] = name + ":8443"
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def start(self, name, config, role):
        path = self.directory / f"{name}.conf"
        path.write_text(config)
        path.chmod(0o444)
        args = ["docker", "run", "--pull", "never", "-d", "--name", name,
                "--label", "pqtls.experiment=true", "--network", self.network,
                "--read-only", "--user", "10001:10001", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", "128m", "--cpus", "0.5",
                "--pids-limit", "64", "--log-opt", "max-size=2m", "--log-opt", "max-file=1",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777"]
        mounts = {path: "/etc/nginx/nginx.conf",
                  self.directory / f"{role}.pem": "/certs/server.pem",
                  self.directory / f"{role}.key": "/certs/server.key",
                  self.directory / "ca.pem": "/certs/ca.pem"}
        for source, target in mounts.items():
            args += ["--mount", f"type=bind,src={source},dst={target},readonly"]
        self.names.append(name)
        run(args + [self.image_id])
        details = json.loads(run(["docker", "inspect", name]))[0]
        self.details[name] = details
        if not details["State"]["Running"]:
            logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=10)
            raise RuntimeError((logs.stdout + logs.stderr)[-1800:])
        if any(details["NetworkSettings"]["Ports"].values()):
            raise RuntimeError("Experiment must not publish host ports")

    def ip(self, profile):
        name = self.targets[profile].rsplit(":", 1)[0]
        return self.container_ip(name)

    def container_ip(self, name):
        return self.details[name]["NetworkSettings"]["Networks"][self.network]["IPAddress"]

    def resources(self):
        """Read cgroup v2 counters without starting processes in measured containers."""
        result = {}
        for name, details in self.details.items():
            try:
                text = Path(f"/proc/{details['State']['Pid']}/cgroup").read_text()
                relative = next(line[3:] for line in text.splitlines() if line.startswith("0::"))
                base = Path("/sys/fs/cgroup") / relative.lstrip("/")
                cpu = {key: int(value) for key, value in
                       (line.split() for line in (base / "cpu.stat").read_text().splitlines())}
                result[name.removeprefix(self.prefix + "-")] = {
                    "cpu": cpu, "memory_current_bytes": int((base / "memory.current").read_text()),
                    "memory_peak_bytes": int((base / "memory.peak").read_text()),
                    "cpu_max": (base / "cpu.max").read_text().strip(),
                }
            except (OSError, StopIteration, ValueError) as exc:
                result[name.removeprefix(self.prefix + "-")] = {"unavailable": type(exc).__name__}
        return result

    def client_command(self, command, mounts):
        name = self.prefix + "-client-" + uuid.uuid4().hex[:8]
        self.names.append(name)
        args = ["docker", "run", "--rm", "--pull", "never", "--name", name,
                "--label", "pqtls.experiment=true", "--network", self.network, "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10001:10001",
                "--memory", "192m", "--cpus", "1", "--pids-limit", "64",
                "--env", "GOMAXPROCS=1", "--entrypoint", command[0]]
        for source, target in mounts.items():
            args += ["--mount", f"type=bind,src={Path(source).resolve()},dst={target},readonly"]
        return args + [self.image_id, *command[1:]]

    def __exit__(self, *unused):
        for name in reversed(self.names):
            try:
                result = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=15)
                if result.returncode and "No such container" not in result.stderr:
                    self.cleanup_errors.append(name)
            except (OSError, subprocess.SubprocessError):
                self.cleanup_errors.append(name)
        if self.network_created:
            try:
                run(["docker", "network", "rm", self.network])
            except (OSError, subprocess.SubprocessError, RuntimeError):
                self.cleanup_errors.append(self.network)
        if self.temp:
            self.temp.cleanup()
