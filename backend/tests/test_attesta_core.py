import json
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from attesta.collector.repo import collect_repo_facts
from attesta.db import Base
from attesta.evidence.export import build_openvex_document, render_client_one_pager_html
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.models import VerdictState
from attesta.rules.generator import draft_rule_with_ai, generate_version_rule
from attesta.rules.loader import load_rule_file, run_rule_fixtures
from attesta.verdicts.engine import evaluate_verdict

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def test_nginx_and_livewire_rule_fixtures_pass() -> None:
    for name in ["nginx-mp4-rce.yaml", "laravel-livewire-rce.yaml"]:
        report = run_rule_fixtures(RULES_DIR / name)
        assert report.passed, f"{name} failed: {report.details}"


def test_verdict_engine_all_six_states() -> None:
    rule, _ = load_rule_file(RULES_DIR / "nginx-mp4-rce.yaml")

    assert (
        evaluate_verdict(
            rule,
            {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.18.0-6ubuntu14.4",
                "config_text": "location /video { mp4; }",
            },
        ).state
        == VerdictState.EXPOSED
    )

    assert (
        evaluate_verdict(
            rule,
            {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.18.0-6ubuntu14.5",
                "config_text": "location /video { mp4; }",
            },
        ).state
        == VerdictState.BACKPORT_PATCHED
    )

    assert (
        evaluate_verdict(
            rule,
            {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.27.1",
                "config_text": "location /video { mp4; }",
            },
        ).state
        == VerdictState.PATCHED
    )

    assert (
        evaluate_verdict(
            rule,
            {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.18.0-6ubuntu14.4",
                "config_text": "location / { try_files $uri =404; }",
            },
        ).state
        == VerdictState.MITIGATED_BY_CONFIG
    )

    assert (
        evaluate_verdict(
            rule,
            {"asset_type": "host", "os_id": "ubuntu-22.04", "package_present": False},
        ).state
        == VerdictState.NOT_APPLICABLE
    )

    assert (
        evaluate_verdict(
            rule,
            {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.18.0-6ubuntu14.4",
                "config_text": None,
            },
        ).state
        == VerdictState.UNKNOWN
    )


def test_repo_collector_composer_and_reachability(tmp_path: Path) -> None:
    rule, _ = load_rule_file(RULES_DIR / "laravel-livewire-rce.yaml")
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "livewire/livewire", "version": "v3.6.3"}]}),
        encoding="utf-8",
    )
    app_dir = tmp_path / "app" / "Livewire"
    app_dir.mkdir(parents=True)
    (app_dir / "Counter.php").write_text(
        "<?php\nclass Counter extends \\Livewire\\Component {}\n",
        encoding="utf-8",
    )

    facts = collect_repo_facts(tmp_path, rule)
    res = evaluate_verdict(rule, facts)
    assert res.state == VerdictState.EXPOSED


def test_evidence_chain_and_tamper_detection(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    key_path = tmp_path / "test_ed25519.key"

    with Session() as db:
        r1 = append_evidence(db, event_type="verdict", subject_id="h1", payload={"state": "exposed"}, key_path=key_path)
        append_evidence(db, event_type="verdict", subject_id="h2", payload={"state": "patched"}, key_path=key_path)
        db.commit()

        ok = verify_evidence_chain(db, key_path=key_path)
        assert ok.valid is True
        assert ok.total_records == 2

        r1.payload = {"state": "patched"}
        db.commit()
        bad = verify_evidence_chain(db, key_path=key_path)
        assert bad.valid is False
        assert bad.broken_at_sequence == 1

    engine.dispose()


def test_auto_generate_ubuntu20_rule_and_ai_drafter(tmp_path: Path) -> None:
    rule_path, report = generate_version_rule(
        advisory_id="USN-6500-1",
        package="openssl",
        os_id="ubuntu-20.04",
        fixed_version="1.1.1f-1ubuntu2.22",
        is_backport=True,
        rules_dir=tmp_path,
    )
    assert rule_path.exists()
    assert report.passed is True


async def test_ai_rule_drafter_offline_fallback(tmp_path: Path) -> None:
    draft = await draft_rule_with_ai(
        advisory_id="CVE-2026-9999",
        advisory_text="This issue only triggers when the `mp4;` config directive is enabled.",
        package="nginx",
        os_id="ubuntu-20.04",
        fixed_version="1.18.0-0ubuntu1.6",
        rules_dir=tmp_path,
    )
    assert draft["fixture_passed"] is True
    assert draft["approved"] is False
    assert len(draft["citations"]) >= 1


def test_openvex_and_html_export() -> None:
    verdicts = [
        {"asset_name": "web-01", "asset_type": "host", "os_id": "ubuntu-22.04", "is_canary": True, "state": "exposed", "reasons": ["mp4; present"]},
        {"asset_name": "web-02", "asset_type": "host", "os_id": "ubuntu-22.04", "is_canary": False, "state": "backport_patched", "reasons": ["1.18.0-6ubuntu14.5"]},
    ]
    vex = build_openvex_document(advisory_id="CVE-2024-7347", author="Attesta", verdicts=verdicts)
    assert vex["statements"][0]["status"] == "affected"
    assert vex["statements"][1]["status"] == "fixed"

    html = render_client_one_pager_html(
        advisory_id="CVE-2024-7347",
        client_tag="acme-corp",
        verdicts=verdicts,
        chain_valid=True,
    )
    assert "CVE-2024-7347" in html
    assert "VERIFIED" in html
