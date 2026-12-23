from pathlib import Path
import shutil

from fastapi.testclient import TestClient

from attesta.api.app import app
from attesta.config import settings
from attesta.db import Base, engine


def test_tier3_nl_query_push_collector_ticketing_and_autosync(tmp_path: Path, monkeypatch) -> None:
    rules_copy = tmp_path / "rules"
    src_rules = Path(__file__).resolve().parents[2] / "rules"
    shutil.copytree(src_rules, rules_copy)

    monkeypatch.setattr(settings, "rules_dir", rules_copy)
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "t3_ed25519.key")
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestClient(app) as client:
        client.auth = ("admin", settings.admin_password_file.read_text().strip())
        assert client.post("/api/demo/seed").status_code == 200

        # 1. Natural-language query
        q_res = client.post("/api/query", json={"question": "which hosts still expose nginx?"})
        assert q_res.status_code == 200
        assert q_res.json()["count"] == 2

        # 2. No-SSH Push collector
        import time
        asset = client.post("/api/assets", json={"name": "edge-agent-01"}).json()
        token = client.post(f"/api/assets/{asset['id']}/rotate-token").json()["push_token"]
        push_res = client.post(
            "/api/collector/push",
            headers={"X-Attesta-Token": token},
            json={
                "timestamp": int(time.time()),
                "asset_name": "edge-agent-01",
                "rule_id": "cve-2024-7347-nginx-mp4",
                "facts": {
                    "asset_type": "host",
                    "os_id": "ubuntu-22.04",
                    "package_present": True,
                    "package_version": "1.18.0-6ubuntu14.5",
                    "config_text": "location /video { mp4; }",
                },
            },
        )
        assert push_res.status_code == 200
        assert push_res.json()["state"] == "backport_patched"

        import json
        replay = client.post("/api/collector/push", json=json.loads(push_res.request.content),
                             headers={"X-Attesta-Token": token})
        assert replay.status_code == 409
        from attesta.models import Asset
        from attesta.db import SessionLocal
        with SessionLocal() as db:
            stored = db.get(Asset, asset["id"]).push_token
            assert stored != token and stored.startswith("sha256:")

        # 3. Ticketing payload preview
        notify_res = client.post(
            "/api/integrations/notify",
            json={"provider": "github", "rule_id": "cve-2024-7347-nginx-mp4"},
        )
        assert notify_res.status_code == 200
        assert "CVE-2024-7347" in notify_res.json()["payload"]["title"]

        # 4. Auto-sync rules from advisories & inventory
        client.post(
            "/api/advisories",
            json={
                "primary_id": "CVE-2026-7777",
                "title": "Sample curl issue",
                "affected_packages": ["curl"],
            },
        )
        sync_res = client.post("/api/rules/auto-sync")
        assert sync_res.status_code == 200
        assert sync_res.json()["generated_count"] >= 1
        assert sync_res.json()["generated"][0]["fixture_passed"] is True
