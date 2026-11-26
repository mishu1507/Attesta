from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

import yaml

from attesta.models import VerdictState
from attesta.rules.schema import RuleDefinition
from attesta.verdicts.engine import VerdictResult, evaluate_verdict


@dataclass
class FixtureTestReport:
    rule_id: str
    passed: bool
    details: list[str]


def load_rule_file(rule_path: Path) -> tuple[RuleDefinition, str]:
    raw = rule_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    rule = RuleDefinition.model_validate(data)
    return rule, raw


def compute_rule_hash(raw_yaml: str) -> str:
    return sha256(raw_yaml.encode("utf-8")).hexdigest()


def run_rule_fixtures(rule_path: Path) -> FixtureTestReport:
    """Validate that a rule passes its vulnerable, fixed, and optional fixtures.

    A rule that fails its own fixture tests cannot be approved.
    """
    rule, _ = load_rule_file(rule_path)
    base_dir = rule_path.parent
    details: list[str] = []
    passed = True

    def _eval_fixture(rel_path: str) -> VerdictResult:
        fixture_file = (base_dir / rel_path).resolve()
        facts = yaml.safe_load(fixture_file.read_text(encoding="utf-8"))
        return evaluate_verdict(rule, facts)

    vuln_res = _eval_fixture(rule.tests.vulnerable_fixture)
    if vuln_res.state != VerdictState.EXPOSED:
        passed = False
        details.append(f"FAIL vulnerable_fixture: expected exposed, got {vuln_res.state.value} ({vuln_res.reasons})")
    else:
        details.append(f"PASS vulnerable_fixture -> {vuln_res.state.value}")

    fixed_res = _eval_fixture(rule.tests.fixed_fixture)
    if fixed_res.state not in {VerdictState.PATCHED, VerdictState.BACKPORT_PATCHED, VerdictState.MITIGATED_BY_CONFIG}:
        passed = False
        details.append(f"FAIL fixed_fixture: expected patched/backport_patched/mitigated, got {fixed_res.state.value}")
    else:
        details.append(f"PASS fixed_fixture -> {fixed_res.state.value}")

    if rule.tests.mitigated_fixture:
        mit_res = _eval_fixture(rule.tests.mitigated_fixture)
        if mit_res.state != VerdictState.MITIGATED_BY_CONFIG:
            passed = False
            details.append(f"FAIL mitigated_fixture: expected mitigated_by_config, got {mit_res.state.value}")
        else:
            details.append(f"PASS mitigated_fixture -> {mit_res.state.value}")

    if rule.tests.unknown_fixture:
        unk_res = _eval_fixture(rule.tests.unknown_fixture)
        if unk_res.state != VerdictState.UNKNOWN:
            passed = False
            details.append(f"FAIL unknown_fixture: expected unknown, got {unk_res.state.value}")
        else:
            details.append(f"PASS unknown_fixture -> {unk_res.state.value}")

    return FixtureTestReport(rule_id=rule.id, passed=passed, details=details)
