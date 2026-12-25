from contextlib import nullcontext
from datetime import datetime, timezone
import json
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from attesta import db, health
from attesta.cli.main import app
from attesta.config import settings
from attesta.evidence.ledger import append_evidence
from attesta.malware import commands


def test_health_gate(tmp_path, monkeypatch):
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "key")
    monkeypatch.setattr(health, "memory_available", lambda: 50)
    monkeypatch.setattr(health.shutil, "disk_usage", lambda p: SimpleNamespace(total=100, free=10))
    with Session(engine) as session:
        monkeypatch.setattr(commands, "session", lambda: nullcontext(session))

        def check(code, *args):
            res = CliRunner().invoke(app, ["--no-banner", "health", "--json", *args])
            assert res.exit_code == code, (res.output, res.exception)
            return json.loads(res.stdout)

        def cycle(status, recurring=True, year=None):
            now = datetime.now(timezone.utc)
            append_evidence(session, event_type=health.EVENT, subject_id="demo", payload=dict(
                recurring=recurring, interval=60, completed=now.replace(year=year or now.year).isoformat(),
                checks={"malware": status}))
            session.commit()

        assert check(3)["status"] == "unknown"
        cycle("ok")
        assert check(2)["checks"][0]["status"] == "review"
        assert check(0, "--disk-limit", "95")["status"] == "ok"
        assert check(3, "--require", "backup")["status"] == "unknown"
        monkeypatch.setattr(health, "service_state", lambda _: "inactive")
        assert check(2, "--disk-limit", "95", "--service", "nginx")["status"] == "review"
        cycle("review")
        cycle("ok", recurring=False)
        assert check(2, "--disk-limit", "95")["checks"][-1]["name"] == "malware"
        cycle("ok", year=2000)
        assert check(3)["status"] == "unknown"
        settings.evidence_key_path.unlink()
        assert check(3)["checks"][-1]["name"] == "ledger"


def test_watch_batch_persists_across_sessions():
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)

    def tick(status, detail="measurement"):
        checks = [dict(name=name, status=status, detail=detail) for name in ("disk", "live.nginx")]
        with Session(engine) as session:
            return health.watch_events(session, "scope", {"checks": checks}, 2)

    assert not tick("review")
    assert not tick("ok")
    assert not tick("review")
    assert [item["event"] for item in tick("review")] == ["alert", "alert"]
    for i in range(100):
        assert not tick("review", str(i))
    assert not tick("ok")
    assert [item["event"] for item in tick("ok")] == ["recovered", "recovered"]
    assert not tick("ok")


def test_security_alert_immediate_and_no_false_recovery():
    state = {}

    def observe(**statuses):
        return health.transitions(state, {"checks": [dict(name=k, status=v) for k,v in statuses.items()]})

    assert observe(malware="review")[0]["event"] == "alert"
    assert observe(ledger="unknown")[0]["name"] == "ledger"
    assert not observe(ledger="unknown")
    assert [c["name"] for c in observe(protection="unknown", malware="ok")] == ["protection"]
    assert [c["name"] for c in observe(protection="ok", malware="ok")] == ["protection", "malware"]


def test_watch_cli_only_prints_changes(monkeypatch):
    import time
    import typer
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)
    monkeypatch.setattr(commands, "session", lambda: Session(engine))
    statuses = iter(["ok", "review", "review", "review", "ok", "ok"])

    def read(*args, **kwargs):
        status = next(statuses, None)
        if status is None:
            raise typer.Exit(0)
        return dict(checked_at="now", checks=[dict(name=k, status=status) for k in ("disk", "memory")])

    monkeypatch.setattr(health, "health", read)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    res = CliRunner().invoke(app, ["--no-banner", "health", "--watch", "60", "--json"])
    assert res.exit_code == 0, res.exception
    alerts, recoveries = [json.loads(line)["changes"] for line in res.stdout.splitlines()]
    assert [x["event"] for x in alerts] == ["alert", "alert"]
    assert [x["event"] for x in recoveries] == ["recovered", "recovered"]
