from datetime import datetime, timezone
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.collector.repo import collect_repo_facts
from attesta.collector.ssh import collect_host_facts_ssh
from attesta.evidence.ledger import append_evidence
from attesta.models import Asset, AssetType, Rule, ScanRun, Verdict, VerdictState
from attesta.rules.schema import RuleDefinition
from attesta.verdicts.engine import evaluate_verdict

CLOSED_STATES = {
    VerdictState.PATCHED.value,
    VerdictState.BACKPORT_PATCHED.value,
    VerdictState.MITIGATED_BY_CONFIG.value,
}


async def run_drift_check(
    db: Session,
    *,
    rule_id: str | None = None,
    override_facts: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Re-verify previously closed verdicts and reopen findings if a fix was reverted."""
    assets = {a.id: a for a in db.execute(select(Asset)).scalars().all()}
    rules_map = {r.rule_id: r for r in db.execute(select(Rule).where(Rule.approved == True)).scalars().all()}  # noqa: E712

    stmt = select(Verdict).order_by(Verdict.created_at.desc())
    if rule_id:
        stmt = stmt.where(Verdict.rule_id == rule_id)
    all_verdicts = db.execute(stmt).scalars().all()

    seen: set[tuple[str, str]] = set()
    targets: list[Verdict] = []
    for v in all_verdicts:
        key = (v.asset_id, v.rule_id)
        if key not in seen:
            seen.add(key)
            if v.state in CLOSED_STATES:
                targets.append(v)

    reopened: list[dict[str, Any]] = []
    still_closed: list[dict[str, Any]] = []

    for prev in targets:
        asset = assets.get(prev.asset_id)
        rule_row = rules_map.get(prev.rule_id)
        if not asset or not rule_row or asset.monitoring_paused:
            continue

        # Also check if a risk acceptance has expired
        now_utc = datetime.now(timezone.utc)
        if (
            prev.lifecycle_state == "risk_accepted"
            and prev.compensating_control_expires_at is not None
            and prev.compensating_control_expires_at.replace(tzinfo=timezone.utc) < now_utc
        ):
            prev.lifecycle_state = "reopened"
            prev.drift_reopened = True

        rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
        if override_facts and asset.name in override_facts:
            facts = override_facts[asset.name]
        elif asset.asset_type == AssetType.REPO.value and asset.repo_path:
            facts = collect_repo_facts(asset.repo_path, rule_def)
        elif asset.host and asset.ssh_user:
            facts = await collect_host_facts_ssh(asset.host, asset.ssh_port, asset.ssh_user, rule_def)
        else:
            facts = prev.raw_facts

        res = evaluate_verdict(rule_def, facts)
        now = datetime.now(timezone.utc)
        is_drift = res.state == VerdictState.EXPOSED

        scan_run = ScanRun(rule_id=rule_def.id, trigger="drift", status="completed", finished_at=now)
        db.add(scan_run)
        db.flush()

        new_v = Verdict(
            scan_run_id=scan_run.id,
            asset_id=asset.id,
            rule_id=rule_def.id,
            state=res.state.value,
            reasons=res.reasons,
            raw_facts=facts,
            first_exposed_at=now if is_drift else prev.first_exposed_at,
            closed_at=None if is_drift else prev.closed_at,
            drift_reopened=is_drift,
        )
        db.add(new_v)

        if is_drift:
            append_evidence(
                db,
                event_type="drift",
                subject_id=f"{asset.name}:{rule_def.id}",
                payload={
                    "asset": asset.name,
                    "rule_id": rule_def.id,
                    "previous_state": prev.state,
                    "new_state": res.state.value,
                    "reasons": res.reasons,
                },
            )
            reopened.append({"asset_name": asset.name, "rule_id": rule_def.id, "previous_state": prev.state, "reasons": res.reasons})
        else:
            still_closed.append({"asset_name": asset.name, "rule_id": rule_def.id, "state": res.state.value})

    db.commit()
    return {
        "checked": len(targets),
        "drift_reopened_count": len(reopened),
        "reopened": reopened,
        "still_closed": still_closed,
    }
