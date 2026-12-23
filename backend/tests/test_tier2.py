from pathlib import Path

from attesta.evidence.export import build_csaf_document
from attesta.rules.eval_harness import evaluate_rule_extraction, summarize_eval_scores
from attesta.rules.loader import load_rule_file
from attesta.sweep.analyzer import analyze_sweep_artifacts

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def test_compromise_sweep_analyzer_clean_and_suspicious() -> None:
    status_clean, findings_clean = analyze_sweep_artifacts(
        {
            "recent_tmp_files": ["/tmp/apt.log"],
            "listening_sockets": ["tcp LISTEN 0 511 0.0.0.0:80 nginx"],
            "recent_passwd_changes": ["ubuntu:1000:/bin/bash"],
        }
    )
    assert status_clean == "no_indicators_found"
    assert findings_clean == []

    status_bad, findings_bad = analyze_sweep_artifacts(
        {
            "recent_tmp_files": ["/tmp/.web_shell.php"],
            "listening_sockets": ["tcp LISTEN 0 128 0.0.0.0:4444 php"],
            "recent_passwd_changes": ["backdoor:1001:/bin/sh"],
        }
    )
    assert status_bad == "suspicious"
    assert len(findings_bad) == 3


def test_csaf_2_0_export() -> None:
    doc = build_csaf_document(
        advisory_id="CVE-2024-7347",
        author="Attesta",
        verdicts=[
            {"asset_name": "web-01", "state": "exposed"},
            {"asset_name": "web-02", "state": "backport_patched"},
            {"asset_name": "web-03", "state": "mitigated_by_config"},
            {"asset_name": "web-04", "state": "unknown"},
        ],
    )
    assert doc["document"]["csaf_version"] == "2.0"
    ps = doc["vulnerabilities"][0]["product_status"]
    assert ps["known_affected"] == ["attesta-web-01"]
    assert ps["fixed"] == ["attesta-web-02"]
    assert ps["known_not_affected"] == ["attesta-web-03"]
    assert ps["under_investigation"] == ["attesta-web-04"]


def test_ai_extraction_eval_harness() -> None:
    golden, _ = load_rule_file(RULES_DIR / "nginx-mp4-rce.yaml")
    score = evaluate_rule_extraction(draft_rule=golden, golden_rule=golden, draft_fixture_passed=True)
    assert score.exact_match is True
    summary = summarize_eval_scores([score])
    assert summary["fixture_pass_rate"] == 1.0
    assert summary["avg_recall"] == 1.0
