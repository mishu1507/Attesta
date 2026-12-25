import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from attesta import alerts, db, health


@pytest.fixture
def lab(monkeypatch):
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)
    clock = [1800000000]
    monkeypatch.setattr(alerts, "epoch", lambda: clock[0])
    with Session(engine) as session:
        def tick(**items):
            checks = []
            for name, value in items.items():
                if isinstance(value, int):
                    checks.append(dict(name=name, status="review" if value >= 90 else "ok", percent=value))
                else:
                    checks.append(dict(name=name, status=value))
            report = dict(checks=checks)
            changes = health.watch_events(session, "lab", report, 1)
            return changes, report.get("digest")
        yield session, clock, tick
    engine.dispose()


def test_expiry_and_critical_bypass(lab):
    session, clock, tick = lab
    alerts.silence(session, "all", 60)
    changes, _ = tick(disk=91, malware="review", ledger="unknown")
    assert [c["name"] for c in changes] == ["malware", "ledger"]
    assert all(c["severity"] == "critical" for c in changes)
    assert not tick(disk=95, malware="review", ledger="unknown")[0]
    clock[0] += 3600
    assert [c["name"] for c in tick(disk=95)[0]] == ["disk"]
    assert not alerts.digest(session)["silences"]
    assert tick(disk=98)[0][0]["severity"] == "critical"
    assert not tick(disk=99)[0]


def test_daily_and_trends(lab):
    session, clock, tick = lab
    assert not tick(disk=75)[1]
    clock[0] += 3600
    tick(disk=91)
    assert alerts.digest(session)["trends"][0]["delta"] == 16
    clock[0] += 23*3600
    alerts.silence(session, "all", 1)
    assert tick(disk=95) == ([], None)
    clock[0] += 60
    changes, daily = tick(disk=95)
    assert not changes and daily["samples"] == 3 and daily["trends"][0]["delta"] == 4
    assert not tick(disk=95)[1]
    clock[0] += 7200
    assert alerts.digest(session)["stale"]


def test_repeated_incidents_are_counted_without_popup_storm(lab):
    session, clock, tick = lab
    emitted = []
    for _ in range(20):
        emitted.extend(tick(disk=93)[0])
        emitted.extend(tick(disk=60)[0])
        clock[0] += 60
    assert [c["event"] for c in emitted] == ["alert", "recovered"]
    assert alerts.digest(session)["recurring"] == {"disk": 20}
    assert alerts.digest(session)["recovered"] == 20
    clock[0] += 610
    assert tick(disk=91)[0][0]["event"] == "alert"


def test_cancel_specific_silence(lab):
    session, _, tick = lab
    alerts.silence(session, "backup", 20)
    assert [c["name"] for c in tick(backup="incomplete", disk=96)[0]] == ["disk"]
    alerts.silence(session, "backup", 0)
    assert tick(backup="incomplete")[0][0]["name"] == "backup"
