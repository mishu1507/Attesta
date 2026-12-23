from pathlib import Path

from fastapi.testclient import TestClient

from attesta.api.app import app
from attesta.config import settings
from attesta.db import Base, engine


def test_demo_seed_auto_rules_and_apply_e2e(tmp_path: Path, monkeypatch) -> None:
    import socket

    connect = socket.socket.connect

    def reject_network(sock, address):
        if isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}:
            return connect(sock, address)
        pytest.fail("The local demo attempted a network connection")

    import pytest
    monkeypatch.setattr(socket.socket, "connect", reject_network)
    # Copy rules dir into tmp_path so auto-generated rules don't pollute workspace rules/
    rules_copy = tmp_path / "rules"
    src_rules = Path(__file__).resolve().parents[2] / "rules"
    import shutil
    shutil.copytree(src_rules, rules_copy)

    monkeypatch.setattr(settings, "rules_dir", rules_copy)
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "api_ed25519.key")
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestClient(app) as client:
        client.auth = ("admin", settings.admin_password_file.read_text().strip())
        assert client.get("/health").status_code == 200

        seed = client.post("/api/demo/seed")
        assert seed.status_code == 200
        assert client.post("/api/demo/seed").status_code == 409
        data = seed.json()
        assert data["seeded"] is True
        assert data["summary"]["exposed"] == 2
        assert data["summary"]["backport_patched"] == 1
        assert data["summary"]["mitigated_by_config"] == 1
        assert data["summary"]["unknown"] == 1

        # Auto-generate an Ubuntu 20.04 rule
        auto_res = client.post(
            "/api/rules/auto-generate",
            json={
                "advisory_id": "CVE-2024-9999",
                "package": "openssl",
                "os_id": "ubuntu-20.04",
                "fixed_version": "1.1.1f-1ubuntu2.22",
            },
        )
        assert auto_res.status_code == 200
        assert auto_res.json()["fixture_passed"] is True

        # Runbook & Downtime-aware one-click apply (dry_run)
        runbook = client.get("/api/runbooks/cve-2024-7347-nginx-mp4")
        assert runbook.status_code == 200
        assert runbook.json()["highest_downtime_risk"] == "none"
        assert runbook.json()["targets"][0]["is_canary"] is True

        apply_res = client.post(
            "/api/remediate/cve-2024-7347-nginx-mp4/apply",
            json={"confirm_downtime": False, "dry_run": True},
        )
        assert apply_res.status_code == 200
        assert apply_res.json()["applied"] is False
        assert apply_res.json()["status"] == "preview"
        assert apply_res.json()["execution_log"][0]["is_canary"] is True

        # Evidence chain, OpenVEX, HTML report
        verify = client.get("/api/evidence/verify")
        assert verify.status_code == 200
        assert verify.json()["valid"] is True

        vex = client.get("/api/evidence/openvex/cve-2024-7347-nginx-mp4")
        assert vex.status_code == 200
        assert len(vex.json()["statements"]) == 5

        report = client.get("/api/evidence/report/cve-2024-7347-nginx-mp4")
        assert report.status_code == 200
        assert "CVE-2024-7347" in report.text
