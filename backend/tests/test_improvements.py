import json
from pathlib import Path

from attesta.collector.repo import collect_repo_facts
from attesta.evidence.export import render_client_one_pager_html
from attesta.rules.container_verify import verify_rule_in_container
from attesta.rules.schema import RuleDefinition

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def test_multi_lockfile_and_comment_stripped_reachability(tmp_path: Path) -> None:
    rule = RuleDefinition.model_validate(
        {
            "id": "py-django-demo",
            "advisory_id": "CVE-2026-0001",
            "title": "Demo Python package",
            "applies_to": {"asset_types": ["repo"], "package": "django"},
            "fixed_versions": {"default": "5.1.2"},
            "exposed_if": [{"version_below_fixed": True}, {"reachability_symbol_used": "django.db.connection"}],
            "tests": {"vulnerable_fixture": "v.yaml", "fixed_fixture": "f.yaml"},
        }
    )
    (tmp_path / "requirements.txt").write_text("django==5.1.1\n", encoding="utf-8")
    # Symbol only inside a comment should NOT count as reachable
    (tmp_path / "views.py").write_text("# import django.db.connection\nprint('ok')\n", encoding="utf-8")
    facts_comment_only = collect_repo_facts(tmp_path, rule)
    assert facts_comment_only["package_version"] == "5.1.1"
    assert facts_comment_only["used_symbols"] == []

    # Symbol in real code SHOULD count
    (tmp_path / "views.py").write_text("from django.db.connection import cursor\n", encoding="utf-8")
    facts_used = collect_repo_facts(tmp_path, rule)
    assert facts_used["used_symbols"] == ["django.db.connection"]


def test_npm_lockfile_detection(tmp_path: Path) -> None:
    rule = RuleDefinition.model_validate(
        {
            "id": "npm-lodash-demo",
            "advisory_id": "CVE-2026-0002",
            "title": "Demo npm package",
            "applies_to": {"asset_types": ["repo"], "package": "lodash"},
            "fixed_versions": {"default": "4.17.21"},
            "tests": {"vulnerable_fixture": "v.yaml", "fixed_fixture": "f.yaml"},
        }
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}),
        encoding="utf-8",
    )
    facts = collect_repo_facts(tmp_path, rule)
    assert facts["package_present"] is True
    assert facts["package_version"] == "4.17.20"
    assert facts["lockfile"] == "package-lock.json"


async def test_container_verify_falls_back_cleanly_when_docker_unavailable() -> None:
    res = await verify_rule_in_container(RULES_DIR / "nginx-mp4-rce.yaml")
    assert res["rule_id"] == "cve-2024-7347-nginx-mp4"
    assert res["fixture_passed"] is True
    assert res["verification_tier"] in {"container_verified", "synthetic_tested"}


def test_executive_one_pager_includes_kpi_summary() -> None:
    html = render_client_one_pager_html(
        advisory_id="CVE-2024-7347",
        client_tag="acme-corp",
        verdicts=[
            {"asset_name": "h1", "asset_type": "host", "os_id": "ubuntu-24.04", "is_canary": False, "state": "patched", "reasons": ["ok"]},
            {"asset_name": "h2", "asset_type": "host", "os_id": "ubuntu-24.04", "is_canary": False, "state": "exposed", "reasons": ["vuln"]},
        ],
        chain_valid=True,
    )
    assert "Total Assets" in html
    assert "Verified Closed" in html
    assert "/api/evidence/verify" in html
