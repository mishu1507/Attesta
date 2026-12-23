from typing import Any

import asyncssh

from attesta.config import settings
from attesta.models import Asset, VerdictState
from attesta.rules.schema import RemediationRunbook, RuleDefinition


def _pick_runbook(rule: RuleDefinition, os_key: str) -> RemediationRunbook | None:
    return next((r for r in rule.remediation if r.os_family == os_key), None) or next(
        (r for r in rule.remediation if r.os_family == "default"), None
    )


def generate_runbook(rule: RuleDefinition, exposed_assets: list[Asset]) -> dict[str, Any]:
    """Generate a canary-first, downtime-aware per-OS remediation runbook with rollback steps."""
    ordered = sorted(exposed_assets, key=lambda a: (not a.is_canary, a.name))
    plan: list[dict[str, Any]] = []
    highest_risk = "none"
    risk_order = {"none": 0, "brief": 1, "reboot_required": 2}

    for asset in ordered:
        os_key = asset.os_id or "default"
        rb = _pick_runbook(rule, os_key)
        risk = rb.downtime_risk if rb else "brief"
        if risk_order.get(risk, 1) > risk_order.get(highest_risk, 0):
            highest_risk = risk

        plan.append(
            {
                "asset_name": asset.name,
                "is_canary": asset.is_canary,
                "os_id": os_key,
                "steps": rb.steps if rb else ["Upgrade package to fixed version"],
                "mitigate_steps": (rb.mitigate_steps if rb and rb.mitigate_steps else (rb.steps if rb else [])),
                "rollback": rb.rollback if rb else ["Revert package version"],
                "health_check": rb.health_check if rb else "Verify service health",
                "preflight_backup_cmd": f"tar -czf /tmp/attesta-backup-{rule.applies_to.package}.tgz /etc/{rule.applies_to.package} 2>/dev/null || true",
                "downtime_risk": risk,
                "downtime_warning": rb.downtime_warning if rb else "Service restart may cause brief downtime.",
                "zero_downtime_alternative": rb.zero_downtime_alternative if rb else None,
            }
        )

    return {
        "rule_id": rule.id,
        "advisory_id": rule.advisory_id,
        "auto_remediate": settings.auto_remediate,
        "enable_remote_apply": settings.enable_remote_apply,
        "canary_first": True,
        "highest_downtime_risk": highest_risk,
        "target_count": len(ordered),
        "targets": plan,
    }


async def apply_runbook_canary_first(
    rule: RuleDefinition,
    exposed_assets: list[Asset],
    *,
    mode: str = "patch",
    confirm_downtime: bool = False,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Apply remediation (patch or mitigate) canary-first with downtime gate."""
    runbook = generate_runbook(rule, exposed_assets)
    effective_risk = "none" if mode == "mitigate" else runbook["highest_downtime_risk"]
    if effective_risk != "none" and not confirm_downtime:
        return {
            "applied": False,
            "requires_downtime_confirmation": True,
            "highest_downtime_risk": effective_risk,
            "message": "Downtime risk detected. Re-submit with confirm_downtime=true or switch to mode='mitigate'.",
            "runbook": runbook,
        }

    if not dry_run and not settings.enable_remote_apply:
        return {
            "applied": False,
            "requires_downtime_confirmation": False,
            "message": "Remote apply is disabled (ATTESTA_ENABLE_REMOTE_APPLY=false). Returning dry-run plan.",
            "runbook": runbook,
        }

    execution_log: list[dict[str, Any]] = []
    ordered = sorted(exposed_assets, key=lambda a: (not a.is_canary, a.name))

    for asset in ordered:
        os_key = asset.os_id or "default"
        rb = _pick_runbook(rule, os_key)
        steps = (rb.mitigate_steps or rb.steps) if (rb and mode == "mitigate") else (rb.steps if rb else [])
        health_cmd = rb.health_check if rb else "true"

        if not dry_run and (not steps or not asset.host or not asset.ssh_user):
            execution_log.append({"asset_name": asset.name, "status": "blocked_missing_target_or_steps"})
            break
        if dry_run:
            execution_log.append(
                {
                    "asset_name": asset.name,
                    "is_canary": asset.is_canary,
                    "mode": "dry_run",
                    "steps_planned": steps,
                    "health_check": health_cmd,
                    "status": "simulated_ok",
                }
            )
            continue

        try:
            async with asyncssh.connect(
                asset.host,
                port=asset.ssh_port,
                username=asset.ssh_user,
                connect_timeout=settings.ssh_timeout_seconds,
            ) as conn:
                for cmd in steps:
                    res = await conn.run(cmd, check=False, timeout=60)
                    if res.exit_status != 0:
                        raise RuntimeError(f"Step failed ({res.exit_status}): {res.stderr}")
                hc = await conn.run(health_cmd, check=False, timeout=15)
                if hc.exit_status != 0:
                    raise RuntimeError(f"Health check failed: {hc.stderr}")
            execution_log.append({"asset_name": asset.name, "is_canary": asset.is_canary, "status": "applied_ok"})
        except Exception as exc:
            execution_log.append(
                {
                    "asset_name": asset.name,
                    "is_canary": asset.is_canary,
                    "status": "failed_aborted",
                    "error": str(exc),
                    "rollback_steps": rb.rollback if rb else [],
                }
            )
            # Canary-first safety: abort remaining hosts immediately on failure
            break

    applied = bool(execution_log) and all(e["status"] == "applied_ok" for e in execution_log)
    return {"applied": applied, "dry_run": dry_run, "execution_log": execution_log,
            "status": "preview" if dry_run else ("applied" if applied else "incomplete")}


def summarize_verdicts(verdicts: list[dict[str, Any]]) -> dict[str, int]:
    counts = {s.value: 0 for s in VerdictState}
    for v in verdicts:
        st = v.get("state", VerdictState.UNKNOWN.value)
        counts[st] = counts.get(st, 0) + 1
    return counts
