"""Only for disposable Compose deployments after check_demo.py."""
import argparse
import json
import subprocess
import time
from uuid import uuid4


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    opt = parser.parse_args()
    compose = ["docker", "compose", "-p", opt.project]

    def run(*args, data=None):
        return subprocess.run([*compose, *args], input=data, capture_output=True,
                              check=True, timeout=90).stdout

    def status(*args):
        return json.loads(run(*args, "attesta", "--no-banner", "status", "--json"))

    api = ("exec", "-T", "api")
    original = status(*api)
    if original["assets"] != 5 or original["ledger"]["records"] != 6 or not original["ledger"]["valid"]:
        raise RuntimeError("Requires the disposable 5-host, 6-record demo")
    pg = ("exec", "-T", "postgres")
    backup = run(*pg, "pg_dump", "-U", "attesta", "-Fc", "attesta")
    clone = "drill_" + uuid4().hex
    run(*pg, "createdb", "-U", "attesta", clone)
    try:
        run(*pg, "pg_restore", "-U", "attesta", "--exit-on-error", "-d", clone, data=backup)
        restored = status("run", "--rm", "-T", "--no-deps", "-e",
                          "ATTESTA_DATABASE_URL=postgresql+psycopg2://attesta@postgres:5432/" + clone, "api")
        if restored != original:
            raise RuntimeError("Restored assessment and ledger state differ")
    finally:
        run(*pg, "dropdb", "-U", "attesta", clone)
    run("restart", "api")
    for _ in range(30):
        try:
            run(*api, "python", "-c",
                "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready',timeout=2)")
            break
        except subprocess.CalledProcessError:
            time.sleep(1)
    else:
        raise RuntimeError("API did not recover")
    if status(*api) != original:
        raise RuntimeError("Signing identity or state changed across restart")
    print("Verified PostgreSQL restore, signatures and API restart")


if __name__ == "__main__":
    main()
