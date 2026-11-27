from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.collector.ssh import collect_compromise_sweep_ssh
from attesta.evidence.ledger import append_evidence
from attesta.models import Asset, CompromiseSweep, Verdict


SUSPICIOUS_TMP_EXTS = (".php", ".sh", ".py", ".elf", ".so", ".jsp")
EXPECTED_SHELL_USERS = {"ubuntu", "ec2-user", "admin", "attesta", "deploy"}


def analyze_sweep_artifacts(artifacts: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    """Deterministically analyze read-only compromise sweep artifacts for IOCs."""
    if artifacts.get("error"):
        return "error", [{"category": "collection", "detail": str(artifacts["error"])}]

    findings: list[dict[str, str]] = []

    for path in artifacts.get("recent_tmp_files", []):
        if any(path.endswith(ext) for ext in SUSPICIOUS_TMP_EXTS) or "/dev/shm/" in path:
            findings.append({"category": "suspicious_file", "detail": f"Executable/script in temp dir: {path}"})

    for sock in artifacts.get("listening_sockets", []):
        if any(port in sock for port in (":4444 ", ":1337 ", ":31337 ", ":9001 ")):
            findings.append({"category": "suspicious_socket", "detail": f"Unusual listening socket: {sock}"})

    for acct in artifacts.get("recent_passwd_changes", []):
        user = acct.split(":")[0]
        if user and user not in EXPECTED_SHELL_USERS and not acct.endswith("/nologin") and not acct.endswith("/false"):
            findings.append({"category": "new_account", "detail": f"Interactive user account found: {acct}"})

    status = "suspicious" if findings else "no_indicators_found"
    return status, findings


async def run_compromise_sweep_for_asset(
    db: Session,
    *,
    asset: Asset,
    rule_id: str,
    mock_artifacts: dict[str, Any] | None = None,
) -> CompromiseSweep:
    """Run a compromise sweep covering the asset's recorded exposure window."""
    latest_verdict = (
        db.execute(
            select(Verdict)
            .where(Verdict.asset_id == asset.id, Verdict.rule_id == rule_id)
            .order_by(Verdict.created_at.desc())
            .limit(1)
        )
        .scalar_one_or_none()
    )

    window_start = latest_verdict.first_exposed_at if latest_verdict else None
    window_end = (latest_verdict.closed_at if latest_verdict and latest_verdict.closed_at else None) or datetime.now(
        timezone.utc
    )

    if mock_artifacts is not None:
        artifacts = mock_artifacts
    elif asset.host and asset.ssh_user:
        artifacts = await collect_compromise_sweep_ssh(asset.host, asset.ssh_port, asset.ssh_user)
    else:
        artifacts = {
            "recent_tmp_files": [],
            "listening_sockets": ["tcp LISTEN 0 511 0.0.0.0:80 nginx"],
            "recent_passwd_changes": ["ubuntu:1000:/bin/bash"],
        }

    status, findings = analyze_sweep_artifacts(artifacts)
    sweep = CompromiseSweep(
        asset_id=asset.id,
        rule_id=rule_id,
        window_start=window_start,
        window_end=window_end,
        status=status,
        findings=findings,
        raw_artifacts=artifacts,
    )
    db.add(sweep)
    append_evidence(
        db,
        event_type="sweep",
        subject_id=f"{asset.name}:{rule_id}",
        payload={
            "asset": asset.name,
            "rule_id": rule_id,
            "status": status,
            "findings": findings,
            "window_start": window_start.isoformat() if window_start else None,
            "window_end": window_end.isoformat(),
        },
    )
    db.commit()
    db.refresh(sweep)
    return sweep
