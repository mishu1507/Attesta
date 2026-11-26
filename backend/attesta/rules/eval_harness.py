from dataclasses import dataclass
from typing import Any

from attesta.rules.schema import RuleDefinition


@dataclass
class EvalScore:
    rule_id: str
    fixture_passed: bool
    condition_recall: float
    condition_precision: float
    exact_match: bool


def _condition_keys(rule: RuleDefinition) -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for c in rule.exposed_if:
        for field_name, val in c.model_dump(exclude_none=True).items():
            keys.add((field_name, str(val)))
    return keys


def evaluate_rule_extraction(
    *,
    draft_rule: RuleDefinition,
    golden_rule: RuleDefinition,
    draft_fixture_passed: bool,
) -> EvalScore:
    """Score an AI-drafted rule against a human-approved golden rule."""
    draft_conds = _condition_keys(draft_rule)
    golden_conds = _condition_keys(golden_rule)

    if not golden_conds and not draft_conds:
        recall = 1.0
        precision = 1.0
    else:
        overlap = len(draft_conds & golden_conds)
        recall = overlap / len(golden_conds) if golden_conds else 0.0
        precision = overlap / len(draft_conds) if draft_conds else 0.0

    return EvalScore(
        rule_id=draft_rule.id,
        fixture_passed=draft_fixture_passed,
        condition_recall=round(recall, 3),
        condition_precision=round(precision, 3),
        exact_match=(draft_conds == golden_conds and draft_fixture_passed),
    )


def summarize_eval_scores(scores: list[EvalScore]) -> dict[str, Any]:
    if not scores:
        return {"count": 0, "fixture_pass_rate": 0.0, "avg_recall": 0.0, "avg_precision": 0.0}
    n = len(scores)
    return {
        "count": n,
        "fixture_pass_rate": round(sum(1 for s in scores if s.fixture_passed) / n, 3),
        "avg_recall": round(sum(s.condition_recall for s in scores) / n, 3),
        "avg_precision": round(sum(s.condition_precision for s in scores) / n, 3),
        "exact_match_rate": round(sum(1 for s in scores if s.exact_match) / n, 3),
    }
