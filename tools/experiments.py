#!/usr/bin/env python3
"""Bounded performance and browser compatibility experiments, never against production."""

import argparse
import hashlib
import json
import os
import platform
import random
import select
import socket
import socketserver
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pqtls
from fixture import Stack


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


SOURCE_FILES = ["pqtls.py", "Dockerfile", "sources.lock.json", "tools/lab.py", "tools/fixture.py",
                "tools/experiments.py", "tools/browser-check.js", "tools/loadclient/main.go",
                "tools/loadclient/go.mod", ".go-version", "tools/build_rootfs.py",
                "tools/browser-trust-check.js"]


def browser_result(value, depth=0):
    """Decode the CLI's JSON-encoded result string without trusting echoed code."""
    if depth > 8:
        return None
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            decoded = None
        if decoded is not None:
            found = browser_result(decoded, depth + 1)
            if found is not None:
                return found
        for suffix in value.split("PQTLS_RESULT=")[1:]:
            if suffix.startswith("{"):
                try:
                    result = json.JSONDecoder().raw_decode(suffix)[0]
                    if isinstance(result, dict) and result.get("executed") is True:
                        return result
                except json.JSONDecodeError:
                    pass
    if isinstance(value, (dict, list)):
        for item in (value.values() if isinstance(value, dict) else value):
            found = browser_result(item, depth + 1)
            if found is not None:
                return found
    return None


def benchmark(stack, args, report):
    binary = ROOT / "bin/pqtls-loadclient"
    if not binary.is_file():
        raise RuntimeError("Run make bin/pqtls-loadclient first")
    report.update({
        "driver_sha256": sha(binary), "method": "Fixed-count closed-loop HTTP/1.1; nearest-rank percentiles",
        "limits": {"gateway_cpu": 0.5, "backend_cpu": 0.5, "client_cpu": 1,
                   "gateway_memory_mib": 128, "client_memory_mib": 192},
        "session_resumption": "Disabled in the server configuration; every observed DidResume must be false",
        "warmup": "3 requests per worker, excluded from latency/RPS and TCP-byte counters",
        "resource_window": "cgroup deltas include warmup, Docker client launch and teardown; latency excludes them",
        "topology": "Go client -> gateway -> HTTPS backend; backend PQ handshake on every request",
        "backend_connection_policy": "Explicit Connection: close in temporary fixture; each response must have connection_requests=1 and session_reused=.",
        "seed": args.seed, "cases": [],
    })
    cases = [(profile, group, mode, concurrency, trial)
             for profile, group in (("compat", "X25519"), ("compat", pqtls.PQ_GROUP), ("strict", pqtls.PQ_GROUP))
             for mode in ("new", "keepalive") for concurrency in (1, 8)
             for trial in range(1, args.trials + 1)]
    random.Random(args.seed).shuffle(cases)
    for profile, group, mode, concurrency, trial in cases:
        before = stack.resources()
        window_start = time.monotonic()
        command = stack.client_command([
            "/pqtls-loadclient", "-target", stack.targets[profile], "-ca", "/ca.pem",
            "-group", group, "-mode", mode, "-requests", str(args.requests),
            "-concurrency", str(concurrency),
        ], {binary: "/pqtls-loadclient", stack.directory / "ca.pem": "/ca.pem"})
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        after = stack.resources()
        window = time.monotonic() - window_start
        if not result.stdout.strip():
            raise RuntimeError("Load client failed: " + result.stderr[-1800:])
        measured = json.loads(result.stdout)
        measured.update({"profile": profile, "trial": trial, "resource_window_seconds": window})
        resources = {}
        for name, last in after.items():
            first = before.get(name, {})
            if "cpu" in first and "cpu" in last:
                resources[name] = {
                    "cpu_seconds": (last["cpu"]["usage_usec"] - first["cpu"]["usage_usec"]) / 1e6,
                    "throttled_seconds": (last["cpu"].get("throttled_usec", 0) - first["cpu"].get("throttled_usec", 0)) / 1e6,
                    "memory_current_bytes": last["memory_current_bytes"],
                    "stack_lifetime_memory_peak_bytes": last["memory_peak_bytes"],
                }
            else:
                resources[name] = last
        measured["resources"] = resources
        report["cases"].append(measured)
        print(f"{'PASS' if measured['passed'] else 'FAIL'} {profile} {group} {mode} c={concurrency} trial={trial}: "
              f"{measured['requests_per_second']:.1f} req/s", flush=True)
        if result.returncode or not measured["passed"]:
            raise RuntimeError("Load case failed its TLS/HTTP invariants")
    report["passed"] = True


class Tunnel(socketserver.BaseRequestHandler):
    """CONNECT-only loopback proxy with an exact test-host/port allowlist."""
    def handle(self):
        remote = None
        try:
            self.request.settimeout(10)
            raw = b""
            while b"\r\n\r\n" not in raw and len(raw) < 8192:
                chunk = self.request.recv(1024)
                if not chunk:
                    return
                raw += chunk
            header, _, extra = raw.partition(b"\r\n\r\n")
            line = header.split(b"\r\n", 1)[0].decode("ascii")
            method, authority, version = line.split(" ")
            destination = self.server.routes.get(authority)
            if method != "CONNECT" or version != "HTTP/1.1" or destination is None:
                self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return
            remote = socket.create_connection(destination, timeout=5)
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if extra:
                remote.sendall(extra)
            while not self.server.stopping.is_set():
                readable, _, _ = select.select([self.request, remote], [], [], 0.5)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (remote if source is self.request else self.request).sendall(data)
        except (OSError, ValueError, UnicodeError):
            return
        finally:
            if remote is not None:
                remote.close()


class Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, routes):
        self.routes = routes
        self.stopping = threading.Event()
        super().__init__(("127.0.0.1", 0), Tunnel)


def browsers(stack, args, report):
    proxy = Proxy({"pqtls.test:8443": (stack.ip("compat"), 8443),
                   "pqtls.test:9443": (stack.ip("strict"), 8443),
                   "pqtls.test:10443": (stack.container_ip(stack.untrusted_name), 8443),
                   "wrong.pqtls.test:11443": (stack.container_ip(stack.origin_name), 8443)})
    worker = threading.Thread(target=proxy.serve_forever, daemon=True)
    worker.start()
    proxy_url = "http://127.0.0.1:" + str(proxy.server_address[1])
    report.update({"browsers": [], "trust_mode": "Disposable context: ignoreHTTPSErrors=true for transport; separate negative trust check uses false",
                   "group_evidence": "Temporary gateway response headers generated from its own $ssl_curve; backend JSON from controlled origin",
                   "scope": "Installed Chrome plus Playwright Firefox/WebKit on Linux; not a Safari/iOS or full release-channel matrix"})
    sessions = []
    base = ["npx", "--yes", "--package", "@playwright/cli@0.1.25", "playwright-cli"]
    out = ROOT / "output/playwright"
    out.mkdir(parents=True, exist_ok=True)
    report["playwright_cli"] = subprocess.check_output(base + ["--version"], text=True, timeout=30).strip()

    def cli(session, command, timeout=45, env=None):
        process = subprocess.run(base + ["-s=" + session, *command, "--json"],
                                 cwd=ROOT, capture_output=True, text=True, timeout=timeout, env=env)
        try:
            value = json.loads(process.stdout)
        except json.JSONDecodeError:
            raise RuntimeError((process.stdout + process.stderr)[-1800:]) from None
        if value.get("isError"):
            raise RuntimeError(value.get("error", str(value))[-1800:])
        return value

    try:
        for browser in ("chrome", "firefox", "webkit"):
            session = stack.prefix + "-" + browser
            sessions.append(session)
            config = {
                "browser": {"browserName": "chromium" if browser == "chrome" else browser,
                            "isolated": True,
                            "launchOptions": {"headless": True, "chromiumSandbox": False,
                                              "proxy": {"server": proxy_url}},
                            "contextOptions": {"ignoreHTTPSErrors": True}},
                "outputDir": str(out / browser), "outputMode": "stdout",
            }
            if browser == "chrome":
                config["browser"]["launchOptions"]["channel"] = "chrome"
            path = stack.directory / (browser + "-cli.json")
            path.write_text(json.dumps(config))
            try:
                cli(session, ["open", "about:blank", "--config", str(path), "--browser", browser])
                # Network/TLS inspection requires Playwright API calls; no DOM locators or test runner.
                observation = cli(session, ["run-code", "--filename", str(ROOT / "tools/browser-check.js")], timeout=60)
                # CLI JSON shape has a textual result block; preserve evidence and parse only our marker.
                serialized = json.dumps(observation)
                result = browser_result(observation)
                if result is None:
                    raise RuntimeError("Missing browser evidence: " + serialized[:1600])
                result["browser"] = browser
                report["browsers"].append(result)
                print(f"BROWSER {browser} {result.get('version')}: " +
                      ", ".join(f"{case['profile']}={case.get('group', case.get('error', 'unknown'))}" for case in result["cases"]), flush=True)
            except Exception as exc:
                report["browsers"].append({"browser": browser, "executed": False, "error": str(exc)})
                print(f"BROWSER ERROR {browser}: {str(exc)[:300]}", flush=True)
            finally:
                try:
                    cli(session, ["close"])
                except Exception:
                    report.setdefault("browser_cleanup_errors", []).append(session)

        # Firefox's Playwright build supports a per-process policy file. The CA
        # is imported only into its temporary profile, never a host trust store.
        session = stack.prefix + "-firefox-trusted"
        policies = stack.directory / "firefox-policies.json"
        policies.write_text(json.dumps({"policies": {"Certificates": {
            "ImportEnterpriseRoots": False, "Install": [str(stack.directory / "ca.pem")],
        }}}))
        trusted_config = stack.directory / "firefox-trusted-cli.json"
        trusted_config.write_text(json.dumps({
            "browser": {"browserName": "firefox", "isolated": True,
                        "launchOptions": {"headless": True, "proxy": {"server": proxy_url}},
                        "contextOptions": {"ignoreHTTPSErrors": False}},
            "outputDir": str(out / "firefox-trusted"), "outputMode": "stdout",
        }))
        environment = dict(os.environ, PLAYWRIGHT_FIREFOX_POLICIES_JSON=str(policies))
        try:
            cli(session, ["open", "about:blank", "--config", str(trusted_config), "--browser", "firefox"],
                env=environment)
            observation = cli(session, ["run-code", "--filename", str(ROOT / "tools/browser-trust-check.js")],
                              timeout=60, env=environment)
            result = browser_result(observation)
            if result is None:
                raise RuntimeError("Missing trusted-browser evidence")
            report["trusted_browser"] = result
            print(f"TRUSTED firefox {result.get('version')}: "
                  f"{'PASS' if result.get('evidence_consistent') else 'FAIL'}", flush=True)
        except Exception as exc:
            report["trusted_browser"] = {"executed": False, "error": str(exc)}
        finally:
            try:
                cli(session, ["close"], env=environment)
            except Exception:
                report.setdefault("browser_cleanup_errors", []).append(session)
    finally:
        proxy.stopping.set()
        proxy.shutdown()
        proxy.server_close()
        worker.join(timeout=3)
    report["passed"] = (
        len(report["browsers"]) == 3 and not report.get("browser_cleanup_errors")
        and all(browser.get("executed") and browser.get("evidence_consistent") for browser in report["browsers"])
        and report.get("trusted_browser", {}).get("executed")
        and report["trusted_browser"].get("evidence_consistent")
        and report["trusted_browser"].get("ignore_https_errors") is False
    )


def write_summary(report, output):
    if report["kind"] == "benchmark":
        lines = ["# PQ TLS: ограниченный нагрузочный эксперимент", "",
                 "Linux, локальная Docker-сеть, 0.5 CPU на gateway и backend. Это лабораторный baseline, не production SLA.", "",
                 "Значения — медиана результатов отдельных прогонов. p95 — медиана p95 прогонов, не объединённый квантиль.", "",
                 "| Профиль | Группа | Режим | Параллельность | req/s | p50 HTTP, мс | p95 HTTP, мс | p95 TLS, мс |", "|---|---|---|---:|---:|---:|---:|---:|"]
        rows = {}
        for case in report.get("cases", []):
            rows.setdefault((case["profile"], case["requested_group"], case["mode"], case["concurrency"]), []).append(case)
        for key, values in sorted(rows.items()):
            med = lambda fn: statistics.median(fn(value) for value in values)
            tls_values = [value["handshake_ms"]["p95"] for value in values if value.get("handshake_ms")]
            tls_text = f"{statistics.median(tls_values):.2f}" if tls_values else "—"
            lines.append(f"| {' | '.join(map(str, key))} | {med(lambda v:v['requests_per_second']):.1f} | "
                         f"{med(lambda v:v['request_ms']['p50']):.2f} | {med(lambda v:v['request_ms']['p95']):.2f} | {tls_text} |")
        lines += ["", "Каждый запрос создаёт новое PQ TLS-соединение gateway → backend. Keep-alive относится только к клиент → gateway.",
                  "TLS tickets/resumption отключены; keep-alive не является возобновлением TLS-сессии.",
                  "Для новых соединений TLS latency включает handshake; HTTP latency включает оба сетевых участка и обработку ответа.",
                  "CPU-счётчики включают прогрев и запуск клиента; memory_peak относится ко времени жизни всего стенда.",
                  "Низкий локальный RTT и CPU quota не позволяют перенести цифры на WAN, другие CPU или большие ответы."]
    else:
        lines = ["# PQ TLS: браузерная матрица Linux", "",
                 "Для транспорта использован временный контекст с отключённой проверкой тестового УЦ. Отдельно проверен отказ без этого исключения.",
                 "Группа frontend взята из временной инструментированной конфигурации gateway; backend проверен отдельно.", "",
                 "| Браузер | Версия | compat | strict | Отклоняет недоверенный сертификат |", "|---|---|---|---|---|"]
        for browser in report.get("browsers", []):
            cases = {case["profile"]: case for case in browser.get("cases", [])}
            def label(profile):
                case = cases.get(profile, {})
                return case.get("group") or ("TLS-соединение не установлено" if case.get("error") else "Не проверено")
            lines.append(f"| {browser['browser']} | {browser.get('version','—')} | {label('compat')} | {label('strict')} | "
                         f"{'Да' if browser.get('untrusted_rejected') else 'Не подтверждено'} |")
        lines += ["", "Firefox и WebKit — сборки Playwright. WebKit на Linux не подтверждает совместимость Safari, iOS или macOS.",
                  "HTTP/2/3 и реальные мобильные устройства в этот прогон не входят. Сертификаты остаются классическими ECDSA.",
                  "Ошибка strict у клиента без PQ считается наблюдаемым ограничением совместимости, а не поводом включать fallback."]
        trusted = report.get("trusted_browser", {})
        lines += ["", "## Отдельная проверка доверия Firefox", "",
                  "Временный частный УЦ установлен только в отдельный временный профиль Firefox; ignoreHTTPSErrors=false.",
                  "Проверяются compat/strict с валидной цепочкой, отказ для неизвестного УЦ и неверного имени.",
                  "Результат: " + ("Подтверждено" if trusted.get("evidence_consistent") else "Не подтверждено") + ".",
                  "Это проверка частного УЦ; публичная WebPKI, Chrome/WebKit без исключений и Safari ещё требуют своих испытаний."]
    output.with_suffix(".md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("benchmark", "browsers"))
    parser.add_argument("--image", default="pq-tls:" + pqtls.VERSION)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if not 20 <= args.requests <= 2000 or not 1 <= args.trials <= 5:
        parser.error("Bounded experiment: requests 20..2000, trials 1..5")
    output = args.report or ROOT / "reports" / (args.kind + ".json")
    report = {"kind": args.kind, "version": pqtls.VERSION,
              "timestamp": datetime.now(timezone.utc).isoformat(), "image": args.image,
              "platform": platform.system() + "/" + platform.machine(), "passed": False,
              "tested_sources": {name: sha(ROOT / name) for name in SOURCE_FILES}}
    stack = None
    try:
        stack = Stack(args.image, close_backend=args.kind == "benchmark", include_untrusted=args.kind == "browsers")
        with stack:
            report["image_id"] = stack.image_id
            (benchmark if args.kind == "benchmark" else browsers)(stack, args, report)
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = str(exc) or "Interrupted"
        report["passed"] = False
        print("EXPERIMENT ERROR: " + report["error"], file=sys.stderr, flush=True)
    finally:
        report["cleanup_ok"] = stack is not None and not stack.cleanup_errors
        report["cleanup_errors"] = stack.cleanup_errors if stack else ["No stack created"]
        report["passed"] = report["passed"] and report["cleanup_ok"]
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        write_summary(report, output)
    print(f"Report: {output}", flush=True)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
