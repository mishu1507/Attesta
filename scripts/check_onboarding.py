"""Exercise an installed UI-enabled wheel with synthetic data and no API keys."""
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import httpx


def main():
    with tempfile.TemporaryDirectory() as work:
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(("ATTESTA_", "PYTHONPATH"))}
        env.update(HOME=work, USERPROFILE=work)
        cli = [sys.executable, "-m", "attesta.cli.main", "--no-banner"]

        def run(*args, expected=0, directory=work):
            task = subprocess.run([*cli, *args], cwd=directory, env=env, timeout=60,
                                  stdout=subprocess.PIPE, text=True)
            if task.returncode != expected:
                raise RuntimeError(f"{args} returned {task.returncode}")
            return task.stdout

        output = run("init")
        password = (Path(work) / ".attesta_admin.key").read_text().strip()
        assert password and password not in output
        assert json.loads(run("check", "--json"))["ready"]
        run("demo", "--once")
        run("demo", "--once", expected=1)
        node = Path(work) / "separate-host"
        files = node / "inputs"
        files.mkdir(parents=True)
        (files / "sample").write_text("ordinary")
        report = str(node / "report.json")
        run("protect", "run", str(files), "--once", directory=node)
        public = json.loads(run("fleet", "identity", directory=node))["public"]
        run("fleet", "export", "test-node", report, directory=node)
        run("fleet", "enroll", "test-node", public, "--group", "test")
        run("fleet", "policy", "test", "--require", "backup")
        policy = str(node / "policy.json")
        hub_key = json.loads(run("fleet", "identity"))["public"]
        run("fleet", "export-policy", "test", policy)
        verified = json.loads(run("fleet", "verify-policy", policy, hub_key, "test", directory=node))
        assert "backup" in verified["required"]
        run("fleet", "import", report)
        run("fleet", "import", report, expected=1)
        assert json.loads(run("fleet", "status"))[0]["missing"] == ["backup"]
        run("fleet", "revoke", "test-node")
        baseline = json.loads(run("status", "--json"))
        assert baseline["assets"] == 5 and baseline["ledger"]["valid"]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen([*cli, "dashboard", "--port", str(port)], cwd=work, env=env)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
                for _ in range(120):
                    if server.poll() is not None:
                        raise RuntimeError("Dashboard exited during startup")
                    try:
                        if client.get("/ready").is_success:
                            break
                    except httpx.ConnectError:
                        pass
                    time.sleep(0.25)
                assert client.get("/").status_code == 401
                auth = ("admin", password)
                html = client.get("/", auth=auth).raise_for_status().text
                assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', html)
                assert any(path.endswith(".js") for path in assets)
                for path in assets:
                    assert client.get(path, auth=auth).raise_for_status().content
                assert client.get("/api/overview", auth=auth).json() == baseline
                assert client.get("/api/fleet").status_code == 401
                assert client.get("/api/fleet", auth=auth).json()["servers"][0]["status"] == "revoked"
                print("Verified local dashboard, authentication and five synthetic hosts")
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    main()
