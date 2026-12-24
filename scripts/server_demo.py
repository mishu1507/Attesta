"""Run a private web server, watch a harmless marker and compare two synthetic app snapshots."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.request import build_opener, ProxyHandler


def main():
    rules = Path(__file__).resolve().parents[1] / "rules"
    if not rules.is_dir():
        rules = Path(sys.prefix) / "share" / "attesta" / "rules"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("ATTESTA_")}
    env.update(ATTESTA_DATABASE_URL="sqlite:///demo.db", PYTHONUTF8="1", NO_COLOR="1", COLUMNS="90")
    cli = [sys.executable, "-m", "attesta.cli.main", "--no-banner"]
    with tempfile.TemporaryDirectory() as work:
        site = Path(work) / "site"
        site.mkdir()
        (site / "index.html").write_text("It works!")
        env.update(HOME=work, USERPROFILE=work, ATTESTA_QUARANTINE_DIR=str(Path(work)/"vault"))
        config = Path(work) / "config"
        config.mkdir()
        policy = config / "cache.conf"
        policy.write_text("no-store")
        policy.chmod(0o600)

        class Handler(SimpleHTTPRequestHandler):
            def end_headers(self):
                if policy.read_text() == "no-store":
                    self.send_header("Cache-Control", "no-store")
                super().end_headers()

            def log_message(self, *args):
                pass

        def run(*args, expected=0):
            result = subprocess.run([*cli, *args], cwd=work, env=env, encoding="utf8",
                                    stdout=subprocess.PIPE, timeout=120)
            if result.returncode != expected:
                raise RuntimeError(f"Unexpected exit from {args[:2]}: {result.returncode}")
            return json.loads(result.stdout)

        handler = partial(Handler, directory=str(site))
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/"
                def health(expected="no-store"):
                    with build_opener(ProxyHandler({})).open(url, timeout=5) as response:
                        if response.read() != b"It works!":
                            raise RuntimeError("Unexpected HTTP response")
                        actual = response.headers.get("Cache-Control", "missing")
                        print(f"GET /  {response.status} OK   Cache-Control: {actual}", flush=True)
                        if actual != expected:
                            raise RuntimeError("Unexpected HTTP cache policy")

                health()
                baseline = run("integrity", "baseline", "config")["baseline_id"]
                run("integrity", "approve", baseline, "--yes")
                backup = run("recovery", "backup", baseline, "cache.conf")["backup_id"]
                print("Approved baseline and backed up cache.conf", flush=True)
                policy.write_text("")
                health("missing")
                diff = run("integrity", "check", baseline, expected=2)
                if diff["counts"] != {"modified": 1} or diff["changes"][0]["path"] != "cache.conf":
                    raise RuntimeError("Missing config change")
                print("Attesta detected modified cache.conf", flush=True)
                plan = run("recovery", "plan", backup)["plan_id"]
                if not run("recovery", "apply", plan, "--yes")["verified"]:
                    raise RuntimeError("Recovery failed")
                if run("integrity", "check", baseline)["status"] != "unchanged":
                    raise RuntimeError("Recovery did not match baseline")
                print("Attesta restored cache.conf and verified the baseline", flush=True)
                health()
                print("$ attesta --no-banner malware monitor site --interval 5", flush=True)
                with subprocess.Popen([*cli, "malware", "monitor", "site", "--interval", "5"],
                                      cwd=work, env=env, stdout=subprocess.PIPE,
                                      encoding="utf8") as monitor:
                    from threading import Timer
                    timer = Timer(120, monitor.kill)
                    timer.start()
                    try:
                        for count in range(3):
                            line = monitor.stdout.readline()
                            if not line:
                                raise RuntimeError("Monitor stopped or timed out")
                            data = json.loads(line)
                            if data["errors"]:
                                raise RuntimeError("Incomplete assessment")
                            print(f"{data['trigger']}   scanned={data['scanned']}   flagged={data['flagged']}", flush=True)
                            if data["flagged"] != int(count == 1) or data["scanned"] != 1:
                                raise RuntimeError("Unexpected monitoring result")
                            marker = site / "test.txt"
                            if count == 0:
                                print("Adding harmless test.txt", flush=True)
                                marker.write_text("ATTESTA-YARA-SELF-TEST-01")
                            elif count == 1:
                                print("YARA match:", next(m["rule"] for f in data["files"] for m in f["matches"]))
                                print("Removing our test.txt", flush=True)
                                marker.unlink()
                        if data["flagged"]:
                            raise RuntimeError("Expected a clean final assessment")
                    finally:
                        timer.cancel()
                        if monitor.poll() is None:
                            monitor.terminate()
                        monitor.wait(timeout=10)
                health()
            finally:
                server.shutdown()

        print("Simulated application on demo-web. No vulnerable code is running.", flush=True)
        for variant in ("vuln", "fixed"):
            fixture = f"livewire_{variant}.yaml"
            print(f"$ attesta scan laravel-livewire-rce.yaml --fixture fixtures/{fixture}", flush=True)
            result = subprocess.run([*cli, "scan", rules / "laravel-livewire-rce.yaml",
                                     "--fixture", rules / "fixtures" / fixture],
                                    cwd=work, env=env, stdout=subprocess.PIPE, encoding="utf8",
                                    timeout=60, check=True)
            verdict = "exposed" if variant == "vuln" else "patched"
            if verdict not in result.stdout:
                raise RuntimeError("Unexpected fixture verdict")
            print(f"{fixture}   {verdict}", flush=True)


if __name__ == "__main__":
    main()
