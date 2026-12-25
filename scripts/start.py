"""Attesta onboarding. Standard library only, no global package installation."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=ROOT, capture=False, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None)
    if capture:
        return result.stdout.strip()


def local():
    if sys.version_info < (3, 11):
        raise SystemExit("Local installation requires Python 3.11 or newer.")
    home = Path.home() / ".attesta-local"
    home.mkdir(mode=0o700, exist_ok=True)
    if home.is_symlink() or (os.name == "posix" and
            (home.stat().st_uid != os.geteuid() or home.stat().st_mode & 0o077)):
        raise SystemExit("Use an owner-only ~/.attesta-local directory.")
    venv = home / "venv"
    state = home / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    if venv.is_symlink() or state.is_symlink():
        raise SystemExit("Choose unlinked state and venv directories.")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("ATTESTA_", "PYTHONPATH", "VITE_"))}
    env.setdefault("PIP_CACHE_DIR", str(home / "pip-cache"))
    run(sys.executable, "-m", "venv", venv, env=env)
    bindir = venv / ("Scripts" if os.name == "nt" else "bin")
    python = bindir / ("python.exe" if os.name == "nt" else "python")
    # Match the container bootstrap before processing project dependencies.
    run(python, "-m", "pip", "install", "--upgrade", "pip>=26.2,<27", env=env)
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm:
        run(npm, "ci", cwd=ROOT / "frontend", env=env)
        run(npm, "run", "build", cwd=ROOT / "frontend", env=env)
    else:
        print("CLI only. Install Node.js 22.12+ with npm and rerun for the dashboard.")
    run(python, "-m", "pip", "install", ".", env=env)
    run(python, "-m", "pip", "check", env=env)
    run(python, "-m", "attesta.cli.main", "--no-banner", "init", cwd=state, env=env)
    print(f"Working directory: {state}\nExecutable: {bindir / 'attesta'}")
    print("Next: attesta dashboard" if npm else "Next: attesta console")


def ready():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(60):
        try:
            with opener.open("http://127.0.0.1:8080/ready", timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit("Dashboard not ready. Check Compose logs for this project.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = ("start", "local", "check", "repair", "upgrade", "rollback", "uninstall")
    parser.add_argument("action", nargs="?", choices=actions, default="start")
    parser.add_argument("--demo", action="store_true", help="Use separate synthetic demo volumes")
    parser.add_argument("--guided", action="store_true", help="Choose the installation interactively")
    args = parser.parse_args()
    print(f"Attesta | {platform.system()} {platform.machine()}", flush=True)
    if args.guided:
        if args.action != "start" or args.demo:
            parser.error("Use --guided by itself")
        choice = input("1 Docker demo, 2 Docker empty, 3 local Python [1]: ").strip() or "1"
        if choice not in ("1", "2", "3"):
            parser.error("Choose 1, 2 or 3")
        args.demo = choice == "1"
        if choice == "3":
            args.action = "local"
    if args.action == "local":
        if args.demo:
            parser.error("Use attesta demo --once in a separate empty directory")
        return local()

    project = "attesta-demo" if args.demo else "attesta-local"
    compose = ["docker", "compose", "-p", project, "-f", "docker-compose.yml"]
    run("docker", "compose", "version")
    try:
        run("docker", "info", "--format", "{{.ServerVersion}}", capture=True)
    except subprocess.CalledProcessError:
        raise SystemExit("Start the local Docker engine and check your Docker context, then retry.")
    if args.action == "uninstall":
        run(*compose, "down")
        print("Containers removed. Named volumes retained.")
        return
    api = [*compose, "exec", "-T", "api", "attesta", "--no-banner"]
    if args.action != "check":
        if args.action == "upgrade":
            # Preserve the running images before building new tags.
            images = {}
            for service in ("api", "frontend"):
                container = run(*compose, "ps", "-q", service, capture=True)
                if not container:
                    raise SystemExit("Start the existing deployment before upgrading.")
                images[service] = run("docker", "inspect", "-f", "{{.Image}}", container, capture=True)
            for service, image in images.items():
                run("docker", "tag", image, f"{project}-{service}:previous")
        if args.action == "rollback":
            for service in ("api", "frontend"):
                run("docker", "image", "inspect", "-f", "{{.Id}}", f"{project}-{service}:previous")
            for service in ("api", "frontend"):
                run("docker", "tag", f"{project}-{service}:previous", f"{project}-{service}:latest")
        flags = {"start": [], "upgrade": ["--build"], "repair": ["--build", "--force-recreate"],
                 "rollback": ["--no-build", "--force-recreate"]}
        run(*compose, "up", "-d", *flags[args.action])
    ready()
    run(*api, "check")
    if args.demo and args.action == "start":
        import json
        status = json.loads(run(*api, "status", "--json", capture=True))
        if not status["assets"] and not status["ledger"]["records"]:
            run(*api, "demo", "--once")
        else:
            print("Reusing existing demo project without reseeding.")
    print("Open http://127.0.0.1:8080/ as admin. Read the local password privately with")
    print(f"docker compose -p {project} exec api cat /data/admin.key")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as error:
        raise SystemExit(f"Missing dependency: {error.filename}. See docs/operations.md.") from error
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"Setup stopped ({error.returncode}). See docs/operations.md.") from error
