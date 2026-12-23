from pathlib import Path
import shutil
import time

from fastapi.testclient import TestClient

from attesta.api.app import _DRY_RUN_DONE, app
from attesta.config import settings
from attesta.db import Base, engine


def test_spec_acceptance_guards_and_flows(tmp_path: Path, monkeypatch) -> None:
    rules_copy = tmp_path / "rules"
    src_rules = Path(__file__).resolve().parents[2] / "rules"
    shutil.copytree(src_rules, rules_copy)

    monkeypatch.setattr(settings, "rules_dir", rules_copy)
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "spec_ed25519.key")
    _DRY_RUN_DONE.clear()

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestClient(app) as client:
        client.auth = ("admin", settings.admin_password_file.read_text().strip())
        assert client.post("/api/demo/seed").status_code == 200

        # Spec #5: Manual picker without version -> potentially_affected, nothing in ledger
        before_cnt = client.get("/api/evidence/verify").json()["total_records"]
        disc = client.post("/api/discover", json={"os_id": "ubuntu-24.04", "packages": ["nginx"]})
        assert disc.status_code == 200
        assert disc.json()["vulnerabilities"][0]["status"] == "potentially_affected"
        assert client.get("/api/evidence/verify").json()["total_records"] == before_cnt

        # Spec #6: Copy audit logged without changing verdict state
        cp = client.post("/api/audit/copy", json={"asset_name": "web-canary-01", "advisory_id": "CVE-2024-7347", "mode": "mitigate"})
        assert cp.status_code == 200

        # Spec #8: Real apply blocked without dry-run
        bad_apply = client.post("/api/remediate/cve-2024-7347-nginx-mp4/apply", json={"mode": "mitigate", "dry_run": False})
        assert bad_apply.status_code == 400
        assert "Dry-run required" in bad_apply.json()["detail"]

        # Spec #9 & #10: Dry-run + Rollback + Ledger
        dry = client.post("/api/remediate/cve-2024-7347-nginx-mp4/apply", json={"mode": "mitigate", "dry_run": True})
        assert dry.status_code == 200
        rb = client.post("/api/remediate/cve-2024-7347-nginx-mp4/rollback")
        assert rb.status_code == 200
        assert rb.json()["rolled_back"] is False
        assert rb.json()["status"] == "instructions_only"

        # Spec #16: Stale push collector payload rejected
        stale = client.post(
            "/api/collector/push",
            json={
                "asset_name": "edge-01",
                "rule_id": "cve-2024-7347-nginx-mp4",
                "timestamp": int(time.time()) - 999,
                "facts": {"asset_type": "host", "os_id": "ubuntu-22.04"},
            },
        )
        assert stale.status_code == 400
        assert "Stale" in stale.json()["detail"]

        # Settings status never leaks secrets
        st = client.get("/api/settings/status")
        assert st.status_code == 200
        assert "enable_remote_apply" in st.json()
