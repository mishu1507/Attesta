import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session

from attesta import db
from attesta.api.app import app
from attesta.config import settings
from attesta.evidence.ledger import append_evidence, verify_evidence_chain


def test_local_access_and_enrollment(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "admin_password_file", tmp_path / "admin.key")
    db.Base.metadata.drop_all(db.engine)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/assets").status_code == 401
        assert client.post("/api/demo/seed").status_code == 401
        assert client.get("/docs", auth=("admin", "wrong")).status_code == 401
        client.auth = ("admin", settings.admin_password_file.read_text().strip())
        assert client.get("/api/assets", headers={"Origin": "https://example.org"}).status_code == 403
        asset = client.post("/api/assets", json={"name": "local"}).json()
        assert "push_token" not in asset
        route = f"/api/assets/{asset['id']}/rotate-token"
        old = client.post(route).json()["push_token"]
        new = client.post(route).json()["push_token"]
        assert old != new
        client.auth = None
        payload = dict(asset_name="local", rule_id="missing", facts={}, timestamp=int(time.time()))
        for headers in ({}, {"X-Attesta-Token": old}):
            assert client.post("/api/collector/push", json=payload, headers=headers).status_code == 401
        payload["asset_name"] = "unknown"
        assert client.post("/api/collector/push", json=payload,
                           headers={"X-Attesta-Token": new}).status_code == 401


def test_missing_identity_does_not_replace_key(tmp_path):
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)
    path = tmp_path / "signing.key"
    with Session(engine) as session:
        args = dict(event_type="test", subject_id="one", payload={}, key_path=path)
        append_evidence(session, **args)
        session.commit()
        original = path.read_bytes()
        path.unlink()
        assert not verify_evidence_chain(session, path).valid
        with pytest.raises(RuntimeError, match="Restore"):
            append_evidence(session, **args)
        assert not path.exists()
        path.write_bytes(original)
        import os
        if os.name == "posix":
            path.chmod(0o644)
            assert not verify_evidence_chain(session, path).valid
        path.chmod(0o600)
        assert verify_evidence_chain(session, path).valid


def test_upgrade_preserves_assets(monkeypatch):
    engine = create_engine("sqlite://")
    monkeypatch.setattr(db, "engine", engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE assets (id INTEGER PRIMARY KEY)")
        conn.exec_driver_sql("INSERT INTO assets VALUES (1)")
    db.init_db()
    db.init_db()
    assert "push_token" in {c["name"] for c in inspect(engine).get_columns("assets")}
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT id, apply_enabled FROM assets").one() == (1, 0)

def test_roles_rechecks_and_recovery(tmp_path, monkeypatch):
    from attesta.api import jobs
    from attesta.api.access import password_path
    from attesta.models import ScanRun, Rule
    from attesta.api import app as api

    async def paused(stop):
        await stop.wait()

    monkeypatch.setattr(api, "worker", paused)
    monkeypatch.setattr(settings, "admin_password_file", tmp_path / "admin.key")
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "ledger.key")
    db.Base.metadata.drop_all(db.engine)
    with TestClient(app) as client:
        for role in ("operator", "auditor"):
            password_path(role).write_text("local-test")
            password_path(role).chmod(0o600)
        client.auth = ("admin", password_path("admin").read_text().strip())
        assert client.post("/api/demo/seed").is_success
        client.auth = ("auditor", "local-test")
        assert client.get("/api/session").json()["role"] == "auditor"
        assert client.get("/api/fleet").json() == {"servers": []}
        assert client.post("/api/fleet", json={}).status_code == 403
        report = client.get("/api/overview").json()
        assert report["assets"] == 5 and report["unassessed"] == 0
        assert report["verdicts"]["exposed"] == 2 and report["ledger"]["valid"]
        assert report["drill"] is None
        assert client.get("/ready").is_success
        assert client.get("/api/reports/findings?state=exposed&severity=high").json()["total"] == 2
        assert client.get("/api/reports/findings?search=nginx&limit=1").json()["total"] == 5
        assert client.get("/api/reports/findings?search=%25").json()["total"] == 0
        assert client.get("/api/reports/findings?export=html").headers["content-type"].startswith("text/html")
        assert client.get("/api/reports/findings?export=x").status_code == 400
        assert len(client.get("/api/reports/findings?export=csv").text.splitlines()) == 6
        assert client.get("/api/assets").status_code == 403
        history = "/api/scans/history"
        source = client.get(history).json()[0]["id"]
        payload = {"run_id": source}
        assert client.post("/api/jobs", json=payload).status_code == 403
        rows = client.get("/api/findings", params={"run_id": source}).json()
        assert rows[0]["severity"] == "high"
        assert len(rows) == 5 and all("raw_facts" not in row for row in rows)
        assert len(client.get("/api/findings?state=unknown").json()) == 1
        client.auth = ("operator", "local-test")
        assert client.post("/api/demo/seed").status_code == 403
        def enqueue():
            result = client.post("/api/jobs", json=payload)
            assert result.status_code == 202, result.text
            return result.json()["id"]

        cancelled = enqueue()
        assert client.post("/api/jobs/cancel", json={"run_id": cancelled}).is_success
        assert jobs.work_once() is False
        run = enqueue()
        with db.SessionLocal.begin() as session:
            session.get(ScanRun, run).status = "running"
        jobs.recover_jobs()
        assert jobs.work_once()
        data = client.get(history, params={"run_id": run}).json()[0]
        assert data["status"] == "completed"
        assert data["summary"]["counts"]["unknown"] == 1
        assert len(client.get("/api/findings").json()) == 5
        failed = enqueue()
        with db.SessionLocal.begin() as session:
            rule = session.query(Rule).filter_by(rule_id=data["rule_id"]).one()
            rule.approved = False
        assert jobs.work_once()
        assert client.get(history, params={"run_id": failed}).json()[0]["status"] == "failed"
        password_path("operator").unlink()
        assert client.get(history).status_code == 401


def test_newer_schema_is_rejected(monkeypatch):
    engine = create_engine("sqlite://")
    monkeypatch.setattr(db, "engine", engine)
    db.init_db()
    with engine.begin() as conn:
        assert conn.exec_driver_sql("SELECT revision FROM attesta_schema ORDER BY revision").scalars().all() == [1, 2]
        conn.exec_driver_sql("INSERT INTO attesta_schema VALUES (3)")
    with pytest.raises(RuntimeError, match="Unsupported"):
        db.init_db()


def test_auth_throttling(monkeypatch):
    from attesta.api import access
    from collections import OrderedDict
    monkeypatch.setattr(access, "_failures", OrderedDict())
    with TestClient(app) as client:
        for _ in range(10):
            assert client.get("/api/session", auth=("admin", "bad")).status_code == 401
        assert client.get("/api/session").status_code == 429
        assert client.get("/health").is_success


def test_unsafe_credentials_fail_closed(tmp_path, monkeypatch):
    import os
    from attesta.api.access import password_path
    from attesta.private_file import read_private
    path = tmp_path / "admin.key"
    monkeypatch.setattr(settings, "admin_password_file", path)
    with TestClient(app) as client:
        auth = ("admin", path.read_text().strip())
        assert client.get("/api/session", auth=auth).is_success
        alias = password_path("operator")
        os.link(path, alias)
        assert client.get("/api/session", auth=auth).status_code == 401
        assert client.get("/ready").status_code == 503
        alias.unlink()
        if os.name == "posix":
            path.chmod(0o644)
            assert client.get("/api/session", auth=auth).status_code == 401
            path.chmod(0o600)
            alias.symlink_to(path)
            with pytest.raises(ValueError):
                read_private(alias)
        assert client.get("/api/session", auth=auth).is_success


@pytest.mark.parametrize("data", [b" ", b"x" * 8193])
def test_invalid_private_file(tmp_path, data):
    from attesta.private_file import read_private
    path = tmp_path / "credential"
    path.write_bytes(data)
    path.chmod(0o600)
    with pytest.raises(ValueError):
        read_private(path)
