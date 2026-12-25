"""Only run inside a fresh, disposable Linux image with networking disabled."""
import hashlib
import json
import os
import selectors
import subprocess
import tempfile
from pathlib import Path

from attesta.db import SessionLocal
from attesta.evidence.ledger import verify_evidence_chain
from attesta.api.jobs import hardening_history, malware_history, recovery_history

assert not any(os.getenv(k) for k in ("ATTESTA_LLM_API_KEY", "ATTESTA_NVD_API_KEY", "ATTESTA_GITHUB_TOKEN"))
with tempfile.TemporaryDirectory() as target, tempfile.TemporaryDirectory() as policy:
    folder = Path(target)
    (folder / "initial").write_text("ordinary")
    hashes = Path(policy) / "hashes.txt"
    hashes.write_text(hashlib.sha256(b"ordinary").hexdigest())
    with subprocess.Popen(["attesta", "--no-banner", "malware", "monitor", target, "--interval", "3",
                           "--hashes", str(hashes)],
                          stdout=subprocess.PIPE, text=True) as worker:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(worker.stdout, selectors.EVENT_READ)
                for trigger in ("scheduled", "change", "scheduled"):
                    assert selector.select(12), "Monitor timeout"
                    data = json.loads(worker.stdout.readline())
                    print(data["trigger"], data["scanned"], data["flagged"])
                    assert data["trigger"] == trigger
                    assert data["hash_list_entries"] == 1
                    if trigger == "scheduled":
                        assert data["flagged"] == data["scanned"]
                        assert any(m["rule"] == "Local_SHA256_Match" for f in data["files"] for m in f["matches"])
                    if data["scanned"] == 1 and trigger == "scheduled":
                        (folder / "marker").write_text("ATTESTA-YARA-SELF-TEST-01")
                    elif trigger == "change":
                        assert data["flagged"] == 1
        finally:
            worker.terminate()
            worker.wait(timeout=10)
run = subprocess.run(["attesta", "--no-banner", "hardening", "assess"], capture_output=True, text=True)
assert run.returncode in (0, 2, 3), run.stderr
report = json.loads(run.stdout)
print(report["profile"], report["counts"])
assert len(report["checks"]) == 59
status = json.loads(subprocess.check_output(["attesta", "--no-banner", "status", "--json"]))
assert status["posture"]["total"] == 59
assert status["posture"]["trend"][-1]["unknown"] == report["counts"].get("unknown", 0)


def integrity(*args):
    result = subprocess.run(["attesta", "--no-banner", "integrity", *args],
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


with tempfile.TemporaryDirectory() as target:
    path = Path(target) / "config"
    path.write_text("test data")
    path.chmod(0o600)
    baseline = integrity("baseline", target)["baseline_id"]
    integrity("approve", baseline, "--yes")

    def recovery(*args):
        result = subprocess.run(["attesta", "--no-banner", "recovery", *args],
                                capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    backup = recovery("backup", baseline, "config")["backup_id"]
    assert recovery("verify", backup)["verified"]
    with subprocess.Popen(["attesta", "--no-banner", "integrity", "monitor", baseline, "--interval", "120"],
                          stdout=subprocess.PIPE, text=True) as worker:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(worker.stdout, selectors.EVENT_READ)

                def receive():
                    assert selector.select(15), "Integrity monitor timeout"
                    data = json.loads(worker.stdout.readline())
                    print("integrity", data["status"], data["counts"])
                    return data

                assert receive()["status"] == "unchanged"
                path.chmod(0o644)
                assert receive()["counts"]["permissions"] == 1
                path.write_text("revised")
                assert receive()["counts"]["modified"] == 1
                path.unlink()
                assert receive()["counts"]["deleted"] == 1
        finally:
            worker.terminate()
            worker.wait(timeout=10)
    plan = recovery("plan", backup)["plan_id"]
    assert not path.exists()
    assert recovery("apply", plan, "--yes")["verified"]
    assert path.read_text() == "test data" and integrity("check", baseline)["status"] == "unchanged"
    assert recovery("rollback", plan, "--yes")["verified"] and not path.exists()
    path.write_text("changed")
    plan = recovery("plan", backup)["plan_id"]
    assert recovery("apply", plan, "--yes")["verified"]
    assert integrity("check", baseline)["status"] == "unchanged"
    assert recovery("rollback", plan, "--yes")["verified"] and path.read_text() == "changed"
    print("Verified missing and modified file recovery with rollback")
    path.write_text("test data")
    path.chmod(0o600)
    snap = recovery("snapshot", baseline)["snapshot_id"]
    assert recovery("drill", snap)["verified"]
    worker_args = ["attesta", "--no-banner", "protect", "run", target, "--once",
                   "--baseline", baseline, "--snapshot", snap]
    cycle = json.loads(subprocess.check_output(worker_args))
    assert cycle["checks"] == {"malware": "ok", "integrity": "ok", "backup": "ok"}
    print("Verified offline protection cycle with baseline and backup drill")
    summary = json.loads(subprocess.check_output(["attesta", "--no-banner", "protect", "summary", "--days", "7"]))
    assert summary["cycles"] == 1 and not summary["attention"]
    path.unlink()
    batch = recovery("plan-tree", snap)["plan_id"]
    assert recovery("apply-group", batch, "--yes")["verified"]
    assert path.read_text() == "test data"
    assert recovery("rollback-group", batch, "--yes")["verified"]
    assert not path.exists()
    status = json.loads(subprocess.check_output(["attesta", "--no-banner", "status", "--json"]))
    assert status["drill"]["verified"] and status["ledger"]["valid"]
    print("Verified encrypted directory backup, drill, group recovery, rollback and status")
with tempfile.TemporaryDirectory() as target:
    (Path(target) / "marker").write_text("ATTESTA-YARA-SELF-TEST-01")
    for expected in [True, False]:
        with subprocess.Popen(["attesta", "--no-banner", "protect", "run", target, "--interval", "60"],
                              stdout=subprocess.PIPE, text=True) as worker:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(worker.stdout, selectors.EVENT_READ)
                    assert selector.select(20), "Protection heartbeat timeout"
                    entry = json.loads(worker.stdout.readline())
                    assert entry["recurring"] and entry["notify"] is expected
                    assert entry["alerts"] == ["malware"]
            finally:
                worker.terminate()
                worker.wait(timeout=10)
    print("Verified recurring protection restart and deduplication")
    worker = json.loads(subprocess.check_output(["attesta", "--no-banner", "protect", "status"]))
    assert worker["worker"]["overdue"] is False
    subprocess.check_output(["attesta", "--no-banner", "silence", "all", "--minutes", "15"])
    with subprocess.Popen(["attesta", "--no-banner", "health", "--watch", "300", "--json"],
                          stdout=subprocess.PIPE, text=True) as watcher:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(watcher.stdout, selectors.EVENT_READ)
                assert selector.select(25), "Critical alert was not delivered"
                events = json.loads(watcher.stdout.readline())["changes"]
                assert any(c["name"] == "malware" and c["severity"] == "critical" for c in events)
        finally:
            watcher.terminate()
            watcher.wait(timeout=10)
    digest = json.loads(subprocess.check_output(["attesta", "--no-banner", "digest", "--json"]))
    assert digest["samples"] == 1 and "all" in digest["silences"]
    assert any(issue["name"] == "malware" for issue in digest["issues"])
    print("Verified offline maintenance, critical alert and health digest")
with SessionLocal() as db:
    assert recovery_history(10, db)[0]["event"] == "batch_rollback_verified"
    assert hardening_history(10, db)[0]["id"] == report["id"]
    assert len(malware_history(20, 0, db)) >= 3
    result = verify_evidence_chain(db)
    print(result)
    assert result.valid
