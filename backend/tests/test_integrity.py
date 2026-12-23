import json
import socket

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

from attesta import db, integrity
from attesta.api.jobs import integrity_history, recovery_history
from attesta.cli.main import app
from attesta.config import settings
from attesta.malware import commands
from attesta.models import EvidenceRecord


@pytest.fixture
def local(tmp_path, monkeypatch):
    engine = create_engine("sqlite://")
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(db, "engine", engine)
    monkeypatch.setattr(commands, "SessionLocal", factory)
    monkeypatch.setattr(settings, "quarantine_dir", tmp_path / "vault")
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "ledger.key")
    monkeypatch.setattr(socket.socket, "connect", lambda *args: pytest.fail("No network allowed"))
    runner = CliRunner()

    def invoke(*args, code=0):
        group = "recovery" if args[0] == "recovery" else "integrity"
        if group == "recovery":
            args = args[1:]
        result = runner.invoke(app, ["--no-banner", group, *map(str, args)])
        assert result.exit_code == code, (result.output, result.exception)
        return json.loads(result.stdout) if code != 1 else result.output

    yield invoke
    engine.dispose()


def test_approval_and_recovery(tmp_path, local):
    root = tmp_path / "watched"
    root.mkdir()
    target = root / "config"
    target.write_text("original")
    baseline = local("baseline", root)["baseline_id"]
    local("check", baseline, code=1)
    target.write_text("changed")
    local("approve", baseline, "--yes", code=1)
    target.write_text("original")
    local("approve", baseline, "--yes")
    assert local("check", baseline)["status"] == "unchanged"
    target.write_text("modified")
    added = root / "added"
    added.write_text("extra")
    report = local("check", baseline, code=2)
    assert report["counts"] == {"created": 1, "modified": 1}
    target.unlink()
    assert local("check", baseline, code=2)["counts"]["deleted"] == 1
    added.unlink()
    target.write_text("original")
    assert local("check", baseline)["status"] == "unchanged"
    assert local("history")[0]["event"] == "integrity_check"
    with commands.SessionLocal() as session:
        assert integrity_history(5, session)[0]["status"] == "unchanged"
        first = session.scalar(select(EvidenceRecord).where(EvidenceRecord.sequence == 1))
        first.payload = {"tampered": True}
        session.commit()
    assert "verification failed" in local("check", baseline, code=1)


def test_partial_is_not_deletion(tmp_path, monkeypatch, local):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "item").write_text("test")
    baseline = local("baseline", root)["baseline_id"]
    local("approve", baseline, "--yes")

    def denied(path):
        raise PermissionError("test denial")

    monkeypatch.setattr(integrity, "snapshot", denied)
    report = local("check", baseline, code=3)
    assert report["changes"] == [] and report["status"] == "incomplete"
    assert "item" in local("baseline", root, code=3)["errors"]


def test_metadata_changes():
    before = dict(type="file", mode="0600", uid=1, gid=2)
    after = dict(before, mode="0644", uid=3, gid=4)
    result = integrity.compare({"entries": {"x": before}}, {"entries": {"x": after}, "errors": {}})
    assert result["counts"] == {"permissions": 1, "owner": 1, "group": 1}

def test_compare_and_retire(tmp_path, local):
    root = tmp_path / "site"
    root.mkdir()
    (root / "file").write_bytes(b"first")
    first = local("baseline", root)["baseline_id"]
    local("approve", first, "--yes")
    (root / "file").write_bytes(b"next")
    second = local("baseline", root)["baseline_id"]
    assert local("compare", first, second)["counts"] == {"modified": 1}
    local("retire", first, "--yes")
    assert "retired" in local("check", first, code=1)
    local("approve", first, "--yes", code=1)
    local("approve", second, "--yes")
    assert local("check", second)["status"] == "unchanged"


@pytest.mark.parametrize("missing", [False, True])
def test_local_restore_and_rollback(tmp_path, local, missing):
    root = tmp_path / "site"
    root.mkdir()
    path = root / "settings.txt"
    path.write_bytes(b"known good")
    baseline = local("baseline", root)["baseline_id"]
    local("approve", baseline, "--yes")
    bid = local("recovery", "backup", baseline, path.name)["backup_id"]
    assert local("recovery", "verify", bid)["verified"]
    assert local("recovery", "plan", bid)["status"] == "unchanged"
    if missing:
        path.unlink()
    else:
        path.write_bytes(b"changed")
    plan = local("recovery", "plan", bid)["plan_id"]
    assert not path.exists() if missing else path.read_bytes() == b"changed"
    assert local("recovery", "apply", plan, "--yes")["verified"]
    assert path.read_bytes() == b"known good"
    assert local("check", baseline)["status"] == "unchanged"
    path.write_bytes(b"later edit")
    local("recovery", "rollback", plan, "--yes", code=1)
    assert path.read_bytes() == b"later edit"
    path.write_bytes(b"known good")
    assert local("recovery", "rollback", plan, "--yes")["verified"]
    assert not path.exists() if missing else path.read_bytes() == b"changed"
    local("recovery", "apply", plan, "--yes", code=1)
    with commands.SessionLocal() as session:
        events = recovery_history(20, session)
        assert events[0]["event"] == "rollback_verified" and events[0]["verified"]
        assert "settings.txt" not in json.dumps(events, default=str)


def test_refuse_stale_plan_and_corrupt_backup(tmp_path, local):
    root = tmp_path / "site"
    root.mkdir()
    path = root / "a"
    path.write_bytes(b"good")
    baseline = local("baseline", root)["baseline_id"]
    local("approve", baseline, "--yes")
    backup = local("recovery", "backup", baseline, "a")["backup_id"]
    path.write_bytes(b"drift")
    local("recovery", "backup", baseline, "a", code=1)
    plan = local("recovery", "plan", backup)["plan_id"]
    path.write_bytes(b"new")
    local("recovery", "apply", plan, "--yes", code=1)
    blob = settings.quarantine_dir / backup / "content.bin"
    blob.write_bytes(blob.read_bytes() + b"x")
    local("recovery", "verify", backup, code=1)
    local("recovery", "plan", backup, code=1)
    assert path.read_bytes() == b"new"


def tree_case(tmp_path, local):
    root = tmp_path / "site"
    root.mkdir()
    (root / "sub").mkdir()
    (root / "sub" / "data").write_bytes(b"known good")
    (root / "php.ini").write_bytes(b"display_errors = On\n")
    baseline = local("baseline", root)["baseline_id"]
    local("approve", baseline, "--yes")
    return root, baseline


def test_directory_recovery_and_drill(tmp_path, local):
    root, baseline = tree_case(tmp_path, local)
    snap = local("recovery", "snapshot", baseline)["snapshot_id"]
    assert local("recovery", "drill", snap)["files"] == 2
    dest = tmp_path / "scratch"
    local("recovery", "restore-copy", snap, dest)
    assert (dest / "sub" / "data").read_bytes() == b"known good"
    local("recovery", "restore-copy", snap, dest, code=1)
    (root / "sub" / "data").unlink()
    (root / "sub").rmdir()
    (root / "php.ini").write_bytes(b"drift")
    (root / "extra").write_bytes(b"keep")
    local("recovery", "snapshot", baseline, code=1)
    plan = local("recovery", "plan-tree", snap)["plan_id"]
    assert local("recovery", "apply-group", plan, "--yes")["files"] == 2
    assert (root / "sub" / "data").read_bytes() == b"known good"
    assert (root / "extra").read_bytes() == b"keep"
    assert local("recovery", "rollback-group", plan, "--yes")["verified"]
    assert not (root / "sub").exists()
    assert (root / "php.ini").read_bytes() == b"drift"


def test_retention_checks_latest_before_expiry(tmp_path, local):
    root, baseline = tree_case(tmp_path, local)
    first, second = [local("recovery", "snapshot", baseline)["snapshot_id"] for _ in range(2)]
    preview = local("recovery", "retention", baseline, "--keep", 1)
    assert preview["would_expire"] == [first]
    assert local("recovery", "drill", first)["verified"]
    assert local("recovery", "retention", baseline, "--keep", 1, "--apply")["expired"] == [first]
    local("recovery", "drill", first, code=1)
    assert local("recovery", "drill", second)["verified"]
    third = local("recovery", "snapshot", baseline)["snapshot_id"]
    with commands.SessionLocal() as db:
        row = db.scalar(select(EvidenceRecord).where(EvidenceRecord.subject_id == third))
        item = row.payload["files"]["php.ini"]["id"]
    (settings.quarantine_dir / item / "content.bin").write_bytes(b"bad")
    local("recovery", "retention", baseline, "--keep", 1, "--apply", code=1)
    assert local("recovery", "drill", second)["verified"]


def test_configuration_guard_and_compensation(tmp_path, local, monkeypatch):
    from attesta import recovery_sets
    root, baseline = tree_case(tmp_path, local)
    path = root / "php.ini"
    args = ("recovery", "plan-config", baseline, "php.ini", "php.display_errors")
    states = iter(["active", "active", "failed"])
    monkeypatch.setattr(recovery_sets, "service_state", lambda name: next(states))
    plan = local(*args, "--service", "nginx")["plan_id"]
    local("recovery", "apply-group", plan, "--yes", code=1)
    assert path.read_bytes() == b"display_errors = On\n"
    plan = local(*args)["plan_id"]
    local("recovery", "apply-group", plan, "--yes")
    assert path.read_bytes() == b"display_errors = Off\n"
    local("recovery", "rollback-group", plan, "--yes")
    assert path.read_bytes() == b"display_errors = On\n"
    plan = local(*args)["plan_id"]
    path.write_bytes(b"new")
    local("recovery", "apply-group", plan, "--yes", code=1)
    assert path.read_bytes() == b"new"
