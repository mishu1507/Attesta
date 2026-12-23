from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from attesta.api.access import require_access
from attesta.api.jobs import router as jobs_router, worker, recover_jobs
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.collector.repo import collect_repo_facts
from attesta.collector.ssh import collect_host_facts_ssh, collect_remote_repo_facts_ssh, discover_server_profile_ssh
from attesta.config import settings
from attesta.db import get_db, init_db
from attesta.drift.monitor import run_drift_check
from attesta.evidence.export import build_csaf_document, build_openvex_document, render_client_one_pager_html
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.feeds.sync import sync_cisa_kev, sync_osv_for_package, upsert_advisory
from attesta.feeds.trackers import sync_debian_tracker, sync_ubuntu_tracker
from attesta.integrations.alerts import build_ticket_payload, send_slack_webhook
from attesta.integrations.nl_query import answer_natural_language_query
from attesta.models import (
    Advisory,
    Approval,
    Asset,
    AssetType,
    AuditLog,
    CollectorReceipt,
    CompromiseSweep,
    EvidenceRecord,
    FeedSyncStatus,
    Rule,
    ScanRun,
    Verdict,
    VerdictState,
)
from attesta.rules.container_verify import verify_rule_in_container
from attesta.rules.eval_harness import evaluate_rule_extraction, summarize_eval_scores
from attesta.rules.generator import auto_generate_rules_from_osv, draft_rule_with_ai, generate_version_rule
from attesta.rules.loader import compute_rule_hash, load_rule_file, run_rule_fixtures
from attesta.rules.schema import RuleDefinition
from attesta.runbooks.generator import apply_runbook_canary_first, generate_runbook, summarize_verdicts
from attesta.scheduler import SCHEDULER_STATE, background_scheduler_loop
from attesta.schemas import (
    AdvisoryIn,
    AdvisoryOut,
    AssetCreate,
    AssetOut,
    EvidenceVerifyOut,
    RuleApproveIn,
    RuleOut,
    ScanRequest,
    VerdictOut,
)
from attesta.sweep.analyzer import run_compromise_sweep_for_asset
from attesta.verdicts.engine import evaluate_verdict


@asynccontextmanager
async def lifespan(_: FastAPI):
    import asyncio

    from attesta.api.access import admin_password
    from attesta.evidence.identity import read_key
    if settings.evidence_key_path.exists() or settings.evidence_key_path.is_symlink():
        read_key(settings.evidence_key_path)
    admin_password()
    init_db()
    # Sync YAML rules from disk on startup and remove leftover deleted dummy rules
    from attesta.db import SessionLocal
    with SessionLocal() as db:
        if settings.rules_dir.exists():
            disk_ids = set()
            for p in sorted(settings.rules_dir.rglob("*.yaml")):
                if "fixtures" not in p.parts:
                    info = _register_rule_file(db, p)
                    disk_ids.add(info["rule_id"])
            for dummy_id in ("cve-2026-4412-nginx-debian-12", "usn-6500-1-openssl-ubuntu-20-04"):
                if dummy_id not in disk_ids:
                    row = db.execute(select(Rule).where(Rule.rule_id == dummy_id)).scalar_one_or_none()
                    if row is not None:
                        db.delete(row)
            db.commit()

    stop_event = asyncio.Event()
    recover_jobs()
    job_task = asyncio.create_task(worker(stop_event))
    sched_task = asyncio.create_task(background_scheduler_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        sched_task.cancel()
        await job_task


app = FastAPI(title="Attesta API", version="0.1.0", lifespan=lifespan)
app.include_router(jobs_router)
app.middleware("http")(require_access)


class AutoRuleIn(BaseModel):
    advisory_id: str
    package: str
    os_id: str = "ubuntu-20.04"
    fixed_version: str
    title: str = ""
    severity: str = "high"
    asset_type: str = "host"


class AIDraftRuleIn(BaseModel):
    advisory_id: str
    advisory_text: str
    package: str
    os_id: str = "ubuntu-22.04"
    fixed_version: str = "1.0.1"


class ApplyRemediateIn(BaseModel):
    mode: str = "patch"  # patch | mitigate
    confirm_downtime: bool = False
    confirm_hostname: str | None = None
    dry_run: bool = True


_DRY_RUN_DONE: set[tuple[str, str]] = set()
_CONSOLE_SESSION: dict[str, str] = {"host": "", "cve": "", "mode": "mitigate"}
_RUNTIME_INTEGRATIONS: dict[str, str] = {"slack_webhook_url": ""}


@app.get("/ready")
def readiness(db: Session = Depends(get_db)):
    from attesta.diagnostics import storage_ready
    try:
        if storage_ready(db):
            return {"status": "ready"}
    except Exception:
        pass
    raise HTTPException(503, "Not ready")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "attesta"}


# --- Feeds & Advisories ---


@app.get("/api/feeds/status")
def get_feed_status(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(FeedSyncStatus)).scalars().all()
    return [
        {
            "source": r.source,
            "last_synced_at": r.last_synced_at,
            "records_synced": r.records_synced,
            "status": r.status,
            "error": r.error,
        }
        for r in rows
    ]


@app.post("/api/feeds/sync/kev")
async def trigger_kev_sync(db: Session = Depends(get_db)) -> dict[str, int]:
    count = await sync_cisa_kev(db)
    return {"synced": count}


@app.post("/api/feeds/sync/osv")
async def trigger_osv_sync(
    package: str, ecosystem: str = "Packagist", db: Session = Depends(get_db)
) -> dict[str, int]:
    count = await sync_osv_for_package(db, package=package, ecosystem=ecosystem)
    return {"synced": count}


@app.get("/api/advisories", response_model=list[AdvisoryOut])
def list_advisories(db: Session = Depends(get_db)) -> list[Advisory]:
    return list(db.execute(select(Advisory).order_by(Advisory.synced_at.desc())).scalars().all())


@app.post("/api/advisories", response_model=AdvisoryOut)
def create_advisory(body: AdvisoryIn, db: Session = Depends(get_db)) -> Advisory:
    adv = upsert_advisory(db, **body.model_dump())
    db.commit()
    db.refresh(adv)
    return adv


# --- Rules, Auto-Generation, AI Draft & Approval ---


@app.get("/api/rules", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db)) -> list[Rule]:
    return list(db.execute(select(Rule)).scalars().all())


def _register_rule_file(db: Session, path, *, drafted_by_ai: bool = False, confidence: float | None = None) -> dict[str, Any]:
    rule_def, raw = load_rule_file(path)
    report = run_rule_fixtures(path)
    r_hash = compute_rule_hash(raw)

    existing = db.execute(select(Rule).where(Rule.rule_id == rule_def.id)).scalar_one_or_none()
    if existing is None:
        existing = Rule(
            rule_id=rule_def.id,
            version=rule_def.version,
            yaml_content=raw,
            content_hash=r_hash,
            fixture_passed=report.passed,
            drafted_by_ai=drafted_by_ai,
            confidence=confidence,
            citations=rule_def.citations,
        )
        db.add(existing)
    else:
        if existing.content_hash != r_hash or not report.passed:
            existing.approved = False
            existing.status = "unreviewed" if report.passed else "tests_failed"
        existing.yaml_content = raw
        existing.content_hash = r_hash
        existing.fixture_passed = report.passed
        existing.citations = rule_def.citations
    advisory = db.scalar(select(Advisory).where(Advisory.primary_id == rule_def.advisory_id))
    existing.advisory_id = advisory.id if advisory else None
    return {"rule_id": rule_def.id, "fixture_passed": report.passed, "details": report.details}


@app.post("/api/rules/load")
def load_rules_from_disk(db: Session = Depends(get_db)) -> dict[str, Any]:
    rules_dir = settings.rules_dir
    if not rules_dir.exists():
        raise HTTPException(status_code=404, detail=f"Rules dir not found: {rules_dir}")

    loaded = [_register_rule_file(db, p) for p in sorted(rules_dir.rglob("*.yaml")) if "fixtures" not in p.parts]
    db.commit()
    return {"loaded": loaded}


@app.post("/api/rules/auto-generate")
def auto_generate_single_rule(body: AutoRuleIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_path, report = generate_version_rule(
        advisory_id=body.advisory_id,
        package=body.package,
        os_id=body.os_id,
        fixed_version=body.fixed_version,
        title=body.title,
        severity=body.severity,
        asset_type=body.asset_type,
        is_backport=("ubuntu" in body.os_id or "debian" in body.os_id),
    )
    info = _register_rule_file(db, rule_path)
    db.commit()
    return {**info, "rule_path": str(rule_path), "details": report.details}


@app.post("/api/rules/auto-generate/osv")
async def auto_generate_from_osv(
    package: str, ecosystem: str = "Ubuntu:20.04", os_id: str = "ubuntu-20.04", db: Session = Depends(get_db)
) -> dict[str, Any]:
    items = await auto_generate_rules_from_osv(package=package, ecosystem=ecosystem, os_id=os_id)
    for item in items:
        from pathlib import Path
        _register_rule_file(db, Path(item["rule_path"]))
    db.commit()
    return {"generated": items}


@app.post("/api/rules/auto-sync")
def auto_sync_rules_from_inventory(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Automatically generate fixture-tested rules for advisories matching inventory OSes."""
    advisories = db.execute(select(Advisory)).scalars().all()
    assets = db.execute(select(Asset)).scalars().all()
    inventory_oses = sorted({a.os_id for a in assets if a.os_id}) or ["ubuntu-22.04"]
    existing_rules = {r.rule_id for r in db.execute(select(Rule)).scalars().all()}

    generated: list[dict[str, Any]] = []
    for adv in advisories:
        pkgs = adv.affected_packages or []
        for pkg in pkgs:
            for os_id in inventory_oses:
                slug = f"{adv.primary_id}-{pkg}-{os_id}".lower().replace("_", "-")
                if any(slug in er or adv.primary_id.lower() in er for er in existing_rules):
                    continue
                rule_path, report = generate_version_rule(
                    advisory_id=adv.primary_id,
                    package=pkg,
                    os_id=os_id,
                    fixed_version="9.9.9-1",
                    title=adv.title,
                    severity=adv.severity,
                    is_backport=("ubuntu" in os_id or "debian" in os_id),
                )
                info = _register_rule_file(db, rule_path)
                existing_rules.add(report.rule_id)
                generated.append(info)
    db.commit()
    return {"generated_count": len(generated), "generated": generated}


@app.post("/api/rules/ai-draft")
async def ai_draft_rule(body: AIDraftRuleIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    draft = await draft_rule_with_ai(
        advisory_id=body.advisory_id,
        advisory_text=body.advisory_text,
        package=body.package,
        os_id=body.os_id,
        fixed_version=body.fixed_version,
    )
    from pathlib import Path
    _register_rule_file(
        db,
        Path(draft["rule_path"]),
        drafted_by_ai=True,
        confidence=draft["confidence"],
    )
    db.commit()
    return draft


@app.post("/api/rules/{rule_id}/approve")
def approve_rule(rule_id: str, body: RuleApproveIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if not rule.fixture_passed:
        raise HTTPException(status_code=400, detail="Rule failed fixture tests and cannot be approved")

    rule.approved = True
    approval = Approval(
        rule_id=rule.id,
        rule_version=rule.version,
        approver=body.approver,
        notes=body.notes,
        fixture_test_passed=True,
    )
    db.add(approval)
    append_evidence(
        db,
        event_type="approval",
        subject_id=rule.rule_id,
        payload={"approver": body.approver, "rule_version": rule.version, "content_hash": rule.content_hash},
    )
    db.commit()
    return {"rule_id": rule.rule_id, "approved": True, "approver": body.approver}


# --- Assets ---


@app.get("/api/assets", response_model=list[AssetOut])
def list_assets(db: Session = Depends(get_db)) -> list[Asset]:
    return list(db.execute(select(Asset).order_by(Asset.name)).scalars().all())


@app.post("/api/assets", response_model=AssetOut)
def create_asset(body: AssetCreate, db: Session = Depends(get_db)) -> Asset:
    asset = Asset(**body.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _collector_digest(token: str) -> str:
    import base64
    from hashlib import sha256
    return "sha256:" + base64.b64encode(sha256(token.encode()).digest()).decode()


@app.post("/api/assets/{asset_id}/rotate-token")
def rotate_token(asset_id: str, db: Session = Depends(get_db)):
    from secrets import token_hex
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    token = token_hex(32)
    asset.push_token = _collector_digest(token)
    db.commit()
    return {"push_token": token}


@app.put("/api/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: str, body: AssetCreate, db: Session = Depends(get_db)) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    for k, v in body.model_dump().items():
        setattr(asset, k, v)
    db.add(AuditLog(action="asset_edit", subject_id=asset.name, details={"asset_id": asset_id}))
    db.commit()
    db.refresh(asset)
    return asset


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    from sqlalchemy import delete as sql_delete

    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    name = asset.name
    db.execute(sql_delete(Verdict).where(Verdict.asset_id == asset_id))
    db.execute(sql_delete(CompromiseSweep).where(CompromiseSweep.asset_id == asset_id))
    db.delete(asset)
    db.add(AuditLog(action="asset_delete", subject_id=name, details={"asset_id": asset_id}))
    db.commit()
    return {"deleted": True, "asset_id": asset_id, "name": name}


# --- Scans & Verdicts ---


@app.post("/api/scans")
async def run_scan(body: ScanRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == body.rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if not rule_row.approved:
        raise HTTPException(status_code=400, detail="Rule must be approved before scanning")

    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    stmt = select(Asset)
    if body.asset_names:
        stmt = stmt.where(Asset.name.in_(body.asset_names))
    assets = db.execute(stmt).scalars().all()

    if not assets:
        raise HTTPException(400, "No matching assets")
    scan_run = ScanRun(rule_id=rule_def.id, trigger=body.trigger, status="running")
    db.add(scan_run)
    db.flush()

    now = datetime.now(timezone.utc)
    results: list[dict[str, Any]] = []

    for asset in assets:
        if asset.asset_type == AssetType.REPO.value and asset.repo_path and asset.host and asset.ssh_user:
            facts = await collect_remote_repo_facts_ssh(asset.host, asset.ssh_port, asset.ssh_user, asset.repo_path, rule_def)
        elif asset.asset_type == AssetType.REPO.value and asset.repo_path:
            facts = collect_repo_facts(asset.repo_path, rule_def)
        elif asset.host and asset.ssh_user and not body.use_fixtures:
            keys = [asset.ssh_key_path] if asset.ssh_key_path else None
            facts = await collect_host_facts_ssh(asset.host, asset.ssh_port, asset.ssh_user, rule_def, client_keys=keys)
        else:
            facts = {"asset_type": asset.asset_type, "os_id": asset.os_id, "collection_error": "No SSH/repo target configured"}

        res = evaluate_verdict(rule_def, facts)

        prev_stmt = (
            select(Verdict)
            .where(Verdict.asset_id == asset.id, Verdict.rule_id == rule_def.id)
            .order_by(Verdict.created_at.desc())
            .limit(1)
        )
        prev = db.execute(prev_stmt).scalar_one_or_none()

        first_exposed = prev.first_exposed_at if prev else None
        closed_at = None
        drift_reopened = False

        if res.state == VerdictState.EXPOSED:
            if first_exposed is None:
                first_exposed = now
            if prev and prev.state in {
                VerdictState.PATCHED.value,
                VerdictState.BACKPORT_PATCHED.value,
                VerdictState.MITIGATED_BY_CONFIG.value,
            }:
                drift_reopened = True
        elif res.state in {
            VerdictState.PATCHED,
            VerdictState.BACKPORT_PATCHED,
            VerdictState.MITIGATED_BY_CONFIG,
        }:
            closed_at = now

        verdict = Verdict(
            scan_run_id=scan_run.id,
            asset_id=asset.id,
            rule_id=rule_def.id,
            state=res.state.value,
            reasons=res.reasons,
            raw_facts=facts,
            first_exposed_at=first_exposed,
            closed_at=closed_at,
            drift_reopened=drift_reopened,
        )
        db.add(verdict)
        append_evidence(
            db,
            event_type="drift" if drift_reopened else "verdict",
            subject_id=f"{asset.name}:{rule_def.id}",
            payload={"asset": asset.name, "rule_id": rule_def.id, "state": res.state.value, "reasons": res.reasons},
        )
        results.append({"asset_name": asset.name, "state": res.state.value, "reasons": res.reasons, "drift_reopened": drift_reopened})

    scan_run.status = "completed"
    scan_run.finished_at = datetime.now(timezone.utc)
    scan_run.summary = summarize_verdicts(results)
    db.commit()
    return {"scan_run_id": scan_run.id, "summary": scan_run.summary, "results": results}


@app.get("/api/verdicts", response_model=list[VerdictOut])
def list_verdicts(
    rule_id: str | None = None,
    latest_only: bool = True,
    db: Session = Depends(get_db),
) -> list[Verdict]:
    stmt = select(Verdict).order_by(Verdict.created_at.desc())
    if rule_id:
        stmt = stmt.where(Verdict.rule_id == rule_id)
    rows = list(db.execute(stmt).scalars().all())
    if not latest_only:
        return rows
    seen: set[tuple[str, str]] = set()
    latest: list[Verdict] = []
    for row in rows:
        key = (row.asset_id, row.rule_id)
        if key not in seen:
            seen.add(key)
            latest.append(row)
    return latest


# --- Runbooks & Downtime-Aware One-Click Apply ---


def _exposed_assets_for_rule(db: Session, rule_id: str) -> list[Asset]:
    verdicts = (
        db.execute(select(Verdict).where(Verdict.rule_id == rule_id, Verdict.state == VerdictState.EXPOSED.value))
        .scalars()
        .all()
    )
    asset_ids = {v.asset_id for v in verdicts}
    if not asset_ids:
        return []
    return list(db.execute(select(Asset).where(Asset.id.in_(asset_ids))).scalars().all())


@app.get("/api/runbooks/{rule_id}")
def get_runbook(rule_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    assets = _exposed_assets_for_rule(db, rule_id)
    return generate_runbook(rule_def, assets)


@app.post("/api/remediate/{rule_id}/apply")
async def apply_remediation(rule_id: str, body: ApplyRemediateIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    assets = _exposed_assets_for_rule(db, rule_id)

    if not body.dry_run:
        if (rule_id, body.mode) not in _DRY_RUN_DONE:
            raise HTTPException(status_code=400, detail="Dry-run required before real apply for this rule and mode")
        if not rule_row.approved:
            raise HTTPException(status_code=400, detail="Rule must be approved before real apply")
        blocked = [a.name for a in assets if not a.apply_enabled]
        if blocked:
            raise HTTPException(status_code=400, detail=f"Apply is disabled on host(s): {', '.join(blocked)}")

    if not body.dry_run and body.mode != "mitigate" and generate_runbook(rule_def, assets)["highest_downtime_risk"] == "reboot_required":
        expected = assets[0].name if assets else ""
        if body.confirm_hostname != expected:
            raise HTTPException(status_code=400, detail=f"reboot_required requires typing hostname '{expected}'")

    result = await apply_runbook_canary_first(
        rule_def,
        assets,
        mode=body.mode,
        confirm_downtime=body.confirm_downtime,
        dry_run=body.dry_run,
    )
    if body.dry_run and result.get("status") == "preview":
        _DRY_RUN_DONE.add((rule_id, body.mode))

    if "execution_log" in result:
        event = {"preview": "remediation_preview", "applied": "remediate"}.get(
            result.get("status"), "remediation_incomplete")
        db.add(AuditLog(action=event, subject_id=rule_id, details={"mode": body.mode, "dry_run": body.dry_run}))
        append_evidence(
            db,
            event_type=event,
            subject_id=rule_id,
            payload={"mode": body.mode, "dry_run": body.dry_run, "confirm_downtime": body.confirm_downtime, "log": result.get("execution_log", [])},
        )
        db.commit()
    return result


@app.post("/api/remediate/{rule_id}/rollback")
def rollback_remediation(rule_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    rb_steps = rule_def.remediation[0].rollback if rule_def.remediation else ["Revert package version"]
    db.add(AuditLog(action="rollback_plan", subject_id=rule_id, details={"steps": rb_steps}))
    append_evidence(db, event_type="rollback_plan", subject_id=rule_id, payload={"steps": rb_steps})
    db.commit()
    return {"rolled_back": False, "status": "instructions_only", "rule_id": rule_id, "steps": rb_steps}


# --- Evidence & Exports ---


@app.get("/api/evidence/verify", response_model=EvidenceVerifyOut)
def verify_ledger(db: Session = Depends(get_db)) -> EvidenceVerifyOut:
    return verify_evidence_chain(db)


@app.get("/api/evidence/records")
def list_evidence_records(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(EvidenceRecord).order_by(EvidenceRecord.sequence.desc()).limit(100)).scalars().all()
    return [
        {
            "sequence": r.sequence,
            "event_type": r.event_type,
            "subject_id": r.subject_id,
            "record_hash": r.record_hash,
            "prev_hash": r.prev_hash,
            "created_at": r.created_at,
        }
        for r in rows
    ]


def _latest_verdicts_for_rule(db: Session, rule_id: str) -> list[dict[str, Any]]:
    assets = {a.id: a for a in db.execute(select(Asset)).scalars().all()}
    rows = db.execute(select(Verdict).where(Verdict.rule_id == rule_id).order_by(Verdict.created_at.desc())).scalars().all()
    seen_assets: set[str] = set()
    out: list[dict[str, Any]] = []
    for v in rows:
        if v.asset_id in seen_assets:
            continue
        seen_assets.add(v.asset_id)
        asset = assets.get(v.asset_id)
        if not asset:
            continue
        out.append(
            {
                "asset_name": asset.name,
                "asset_type": asset.asset_type,
                "os_id": asset.os_id,
                "is_canary": asset.is_canary,
                "state": v.state,
                "reasons": v.reasons,
                "created_at": v.created_at.isoformat(),
            }
        )
    return out


@app.get("/api/evidence/openvex/{rule_id}")
def export_openvex(rule_id: str, db: Session = Depends(get_db)) -> Response:
    import json
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    verdicts = _latest_verdicts_for_rule(db, rule_id)
    doc = build_openvex_document(advisory_id=rule_def.advisory_id, author="Attesta", verdicts=verdicts)
    return Response(content=json.dumps(doc, indent=2), media_type="application/json")


@app.get("/api/evidence/csaf/{rule_id}")
def export_csaf(rule_id: str, db: Session = Depends(get_db)) -> Response:
    import json
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    verdicts = _latest_verdicts_for_rule(db, rule_id)
    doc = build_csaf_document(advisory_id=rule_def.advisory_id, author="Attesta", verdicts=verdicts)
    return Response(content=json.dumps(doc, indent=2), media_type="application/json")


# --- Tier 2: Drift Detection & Compromise Sweeps ---


class DriftCheckIn(BaseModel):
    rule_id: str | None = None
    simulate_revert_asset: str | None = None


class SweepIn(BaseModel):
    simulate_ioc_asset: str | None = None


@app.post("/api/drift/check")
async def trigger_drift_check(body: DriftCheckIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    overrides = None
    if body.simulate_revert_asset:
        overrides = {
            body.simulate_revert_asset: {
                "asset_type": "host",
                "os_id": "ubuntu-22.04",
                "package_present": True,
                "package_version": "1.18.0-6ubuntu14.4",
                "config_text": "location /video { mp4; }",
            }
        }
    return await run_drift_check(db, rule_id=body.rule_id, override_facts=overrides)


@app.get("/api/drift/alerts", response_model=list[VerdictOut])
def list_drift_alerts(db: Session = Depends(get_db)) -> list[Verdict]:
    stmt = select(Verdict).where(Verdict.drift_reopened == True).order_by(Verdict.created_at.desc())  # noqa: E712
    return list(db.execute(stmt).scalars().all())


@app.post("/api/sweep/{rule_id}")
async def trigger_compromise_sweep(rule_id: str, body: SweepIn | None = None, db: Session = Depends(get_db)) -> dict[str, Any]:
    assets = db.execute(select(Asset)).scalars().all()
    sweeps_out = []
    for asset in assets:
        mock_artifacts = None
        if body and body.simulate_ioc_asset == asset.name:
            mock_artifacts = {
                "recent_tmp_files": ["/tmp/.cache_shell.php"],
                "listening_sockets": ["tcp LISTEN 0 128 0.0.0.0:4444 php"],
                "recent_passwd_changes": ["ubuntu:1000:/bin/bash"],
            }
        sw = await run_compromise_sweep_for_asset(db, asset=asset, rule_id=rule_id, mock_artifacts=mock_artifacts)
        sweeps_out.append(
            {
                "id": sw.id,
                "asset_name": asset.name,
                "status": sw.status,
                "findings": sw.findings,
                "window_start": sw.window_start,
                "window_end": sw.window_end,
            }
        )
    return {"rule_id": rule_id, "sweeps": sweeps_out}


@app.get("/api/sweeps")
def list_sweeps(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    assets = {a.id: a.name for a in db.execute(select(Asset)).scalars().all()}
    rows = db.execute(select(CompromiseSweep).order_by(CompromiseSweep.created_at.desc()).limit(50)).scalars().all()
    return [
        {
            "id": r.id,
            "asset_name": assets.get(r.asset_id, r.asset_id),
            "rule_id": r.rule_id,
            "window_start": r.window_start,
            "window_end": r.window_end,
            "status": r.status,
            "findings": r.findings,
            "created_at": r.created_at,
        }
        for r in rows
    ]


# --- Tier 3: Natural-Language Query, Push Collector & Ticketing ---


class NLQueryIn(BaseModel):
    question: str
    client_tag: str | None = None


class PushFactsIn(BaseModel):
    asset_name: str
    rule_id: str
    facts: dict[str, Any]
    timestamp: int


class NotifyIn(BaseModel):
    provider: str = "slack"  # slack, github, jira
    rule_id: str
    webhook_url: str | None = None


@app.post("/api/query")
def nl_query(body: NLQueryIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    return answer_natural_language_query(db, body.question, client_tag=body.client_tag)


@app.post("/api/collector/push")
def push_collector_facts(
    body: PushFactsIn,
    x_attesta_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """No-SSH push collector endpoint with per-host token and replay/staleness check."""
    import time

    if body.timestamp is not None and abs(int(time.time()) - body.timestamp) > 300:
        raise HTTPException(status_code=400, detail="Stale or replayed push payload (timestamp > 300s old)")

    asset = db.execute(select(Asset).where(Asset.name == body.asset_name)).scalar_one_or_none()
    from secrets import compare_digest
    if not (asset and asset.push_token and x_attesta_token):
        raise HTTPException(status_code=401, detail="Invalid collector credentials")
    expected = asset.push_token
    if not expected.startswith("sha256:"):
        expected = _collector_digest(expected)
    if not compare_digest(_collector_digest(x_attesta_token), expected):
        raise HTTPException(status_code=401, detail="Invalid collector credentials")

    rule_row = db.execute(select(Rule).where(Rule.rule_id == body.rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if not rule_row.approved:
        raise HTTPException(status_code=400, detail="Rule must be approved before evaluating pushed facts")

    import json
    from hashlib import sha256
    from sqlalchemy import delete
    from sqlalchemy.exc import IntegrityError
    receipt = sha256(json.dumps(body.model_dump(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    db.execute(delete(CollectorReceipt).where(CollectorReceipt.expires < int(time.time())))
    db.add(CollectorReceipt(digest=receipt, expires=body.timestamp + 300))
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Duplicate collector submission") from exc
    asset.push_token = expected
    asset.last_facts_snapshot = body.facts
    asset.last_facts_at = datetime.now(timezone.utc)

    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    res = evaluate_verdict(rule_def, body.facts)
    now = datetime.now(timezone.utc)
    scan_run = ScanRun(rule_id=rule_def.id, trigger="push", status="completed", finished_at=now)
    db.add(scan_run)
    db.flush()

    verdict = Verdict(
        scan_run_id=scan_run.id,
        asset_id=asset.id,
        rule_id=rule_def.id,
        state=res.state.value,
        reasons=res.reasons,
        raw_facts=body.facts,
        first_exposed_at=now if res.state == VerdictState.EXPOSED else None,
        closed_at=now if res.state in {VerdictState.PATCHED, VerdictState.BACKPORT_PATCHED, VerdictState.MITIGATED_BY_CONFIG} else None,
    )
    db.add(verdict)
    append_evidence(
        db,
        event_type="verdict",
        subject_id=f"{asset.name}:{rule_def.id}",
        payload={"asset": asset.name, "source": "push_collector", "state": res.state.value, "reasons": res.reasons},
    )
    db.commit()
    return {"asset_name": asset.name, "rule_id": rule_def.id, "state": res.state.value, "reasons": res.reasons}


@app.post("/api/integrations/notify")
async def notify_integration(body: NotifyIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == body.rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    exposed = _exposed_assets_for_rule(db, body.rule_id)
    payload = build_ticket_payload(
        provider=body.provider,
        advisory_id=rule_def.advisory_id,
        rule_id=body.rule_id,
        exposed_assets=[a.name for a in exposed],
        reasons=[f"{len(exposed)} exposed host(s) require remediation"],
    )
    dispatched = False
    if body.provider == "slack" and body.webhook_url:
        dispatched = await send_slack_webhook(body.webhook_url, payload)
    return {"provider": body.provider, "dispatched": dispatched, "payload": payload}


# --- Server Config Discovery & Latest Vulnerability Matcher ---


class DiscoverIn(BaseModel):
    asset_name: str | None = None
    os_id: str = "ubuntu-24.04"
    packages: list[str] = ["nginx", "openssh-server", "openssl", "curl"]
    package_versions: dict[str, str] = {}
    use_cached: bool = False


_BUILTIN_ADVISORY_CATALOG: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2024-7347",
        "package": "nginx",
        "severity": "high",
        "title": "nginx ngx_http_mp4_module out-of-bounds read when mp4; directive is enabled",
        "fixed_versions": {"ubuntu-22.04": "1.18.0-6ubuntu14.5", "ubuntu-24.04": "1.24.0-2ubuntu7.1", "debian-12": "1.22.1-9+deb12u2", "default": "1.27.1"},
        "mitigate_cmd": "grep -rl 'mp4;' /etc/nginx/ | xargs -r sed -i 's/\\bmp4\\s*;/# mp4; # mitigated/g' && nginx -t && systemctl reload nginx",
        "patch_cmd": "apt-get update && apt-get install -y --only-upgrade nginx && nginx -t && systemctl reload nginx",
        "rule_id": "cve-2024-7347-nginx-mp4",
    },
    {
        "cve_id": "CVE-2024-6387",
        "package": "openssh-server",
        "severity": "critical",
        "title": "OpenSSH regreSSHion unauthenticated RCE in sshd on glibc Linux",
        "fixed_versions": {"ubuntu-24.04": "1:9.6p1-3ubuntu13.3", "ubuntu-22.04": "1:8.9p1-3ubuntu0.10", "debian-12": "1:9.2p1-2+deb12u3", "default": "9.8p1"},
        "mitigate_cmd": "echo 'LoginGraceTime 0' | tee /etc/ssh/sshd_config.d/99-attesta-mitigate.conf && sshd -t && systemctl reload ssh",
        "patch_cmd": "apt-get update && apt-get install -y --only-upgrade openssh-server && sshd -t && systemctl reload ssh",
        "rule_id": None,
    },
    {
        "cve_id": "CVE-2024-5535",
        "package": "openssl",
        "severity": "high",
        "title": "OpenSSL SSL_select_next_proto buffer overread",
        "fixed_versions": {"ubuntu-24.04": "3.0.13-0ubuntu3.3", "ubuntu-22.04": "3.0.2-0ubuntu1.18", "ubuntu-20.04": "1.1.1f-1ubuntu2.23", "default": "3.3.1"},
        "mitigate_cmd": "Disable ALPN/NPN negotiation on untrusted TLS listeners if upgrade is deferred",
        "patch_cmd": "apt-get update && apt-get install -y --only-upgrade openssl libssl3",
        "rule_id": None,
    },
    {
        "cve_id": "CVE-2023-38545",
        "package": "curl",
        "severity": "critical",
        "title": "curl SOCKS5 heap buffer overflow",
        "fixed_versions": {"ubuntu-22.04": "7.81.0-1ubuntu1.14", "ubuntu-20.04": "7.68.0-1ubuntu2.20", "default": "8.4.0"},
        "mitigate_cmd": "Block outbound SOCKS5h proxy schemes in curlrc / app config",
        "patch_cmd": "apt-get update && apt-get install -y --only-upgrade curl libcurl4",
        "rule_id": None,
    },
    {
        "cve_id": "CVE-2025-54068",
        "package": "livewire/livewire",
        "severity": "critical",
        "title": "Livewire v3 property hydration / mount RCE",
        "fixed_versions": {"default": "3.6.4"},
        "mitigate_cmd": "Restrict public Livewire /livewire/update route via middleware/WAF until upgraded",
        "patch_cmd": "composer update livewire/livewire --with-all-dependencies && php artisan test",
        "rule_id": "ghsa-livewire-rce",
    },
]


@app.post("/api/discover")
async def discover_and_match_vulnerabilities(body: DiscoverIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Scan a real server's config over SSH (or use manual stack selection) and list matching latest CVEs."""
    import httpx
    from attesta.rules.generator import OS_TO_OSV_ECOSYSTEM
    from attesta.verdicts.engine import compare_versions

    profile: dict[str, Any] = {
        "source": "manual",
        "os_id": body.os_id,
        "packages": {p: body.package_versions.get(p) or "unknown" for p in body.packages},
        "active_services": [],
        "snapshot_at": None,
    }
    sources_checked: list[dict[str, str]] = [
        {"source": "builtin_catalog", "status": "ok", "checked_at": datetime.now(timezone.utc).isoformat()}
    ]

    if body.asset_name:
        asset = db.execute(select(Asset).where(Asset.name == body.asset_name)).scalar_one_or_none()
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found")
        if body.use_cached and asset.last_facts_snapshot:
            profile = {
                "source": f"cached:{asset.name}",
                "snapshot_at": asset.last_facts_at.isoformat() if asset.last_facts_at else None,
                **asset.last_facts_snapshot,
            }
        elif asset.host and asset.ssh_user:
            keys = [asset.ssh_key_path] if asset.ssh_key_path else None
            scanned = await discover_server_profile_ssh(asset.host, asset.ssh_port, asset.ssh_user, client_keys=keys)
            if scanned.get("error"):
                raise HTTPException(status_code=400, detail=scanned["error"])
            now = datetime.now(timezone.utc)
            asset.last_facts_snapshot = scanned
            asset.last_facts_at = now
            asset.coverage_level = "full"
            db.commit()
            profile = {"source": f"ssh:{asset.name}", "snapshot_at": now.isoformat(), **scanned}
        elif asset.os_id:
            profile["os_id"] = asset.os_id
            profile["source"] = f"inventory:{asset.name}"

    os_id = profile["os_id"]
    pkg_map: dict[str, str] = profile["packages"]
    vulns: list[dict[str, Any]] = []
    seen_cves: set[str] = set()

    # 1. Match curated catalog with mitigate + patch commands & installed version comparison
    for item in _BUILTIN_ADVISORY_CATALOG:
        pkg = item["package"]
        if pkg not in pkg_map:
            continue
        installed = pkg_map[pkg]
        fixed = item["fixed_versions"].get(os_id) or item["fixed_versions"].get("default", "")
        status = "potentially_affected" if installed == "unknown" else "check_needed"
        if installed != "unknown" and fixed:
            status = "exposed" if compare_versions(installed, fixed) < 0 else "patched"
        seen_cves.add(item["cve_id"])
        adv_row = db.execute(select(Advisory).where(Advisory.primary_id == item["cve_id"])).scalar_one_or_none()
        vulns.append(
            {
                "cve_id": item["cve_id"],
                "package": pkg,
                "installed_version": installed,
                "fixed_version": fixed,
                "severity": item["severity"],
                "kev_listed": adv_row.kev_listed if adv_row else False,
                "epss_score": adv_row.epss_score if adv_row else None,
                "title": item["title"],
                "status": status,
                "mitigate_cmd": item["mitigate_cmd"],
                "patch_cmd": item["patch_cmd"],
                "rule_id": item["rule_id"],
            }
        )

    # 2. Fetch live latest advisories from OSV.dev for discovered packages
    osv_eco = OS_TO_OSV_ECOSYSTEM.get(os_id, "Ubuntu:24.04")
    osv_failed = False
    async with httpx.AsyncClient(timeout=8) as client:
        for pkg in list(pkg_map.keys())[:5]:
            eco = "Packagist" if "/" in pkg else osv_eco
            try:
                resp = await client.post(
                    "https://api.osv.dev/v1/query",
                    json={"package": {"name": pkg, "ecosystem": eco}},
                )
                if resp.status_code != 200:
                    osv_failed = True
                    continue
                for v in resp.json().get("vulns", [])[:4]:
                    cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v.get("id", ""))
                    if not cve or cve in seen_cves:
                        continue
                    fixed_ver = ""
                    for aff in v.get("affected", []):
                        for rng in aff.get("ranges", []):
                            for ev in rng.get("events", []):
                                if "fixed" in ev:
                                    fixed_ver = ev["fixed"]
                                    break
                    installed = pkg_map[pkg]
                    status = "potentially_affected" if installed == "unknown" else "check_needed"
                    if installed != "unknown" and fixed_ver:
                        status = "exposed" if compare_versions(installed, fixed_ver) < 0 else "patched"
                    seen_cves.add(cve)
                    vulns.append(
                        {
                            "cve_id": cve,
                            "package": pkg,
                            "installed_version": installed,
                            "fixed_version": fixed_ver or "latest",
                            "severity": "high",
                            "kev_listed": False,
                            "epss_score": None,
                            "title": v.get("summary") or cve,
                            "status": status,
                            "mitigate_cmd": f"Restrict external access to {pkg} or apply vendor config workaround",
                            "patch_cmd": f"apt-get update && apt-get install -y --only-upgrade {pkg}" if "/" not in pkg else f"composer update {pkg}",
                            "rule_id": None,
                        }
                    )
            except Exception:
                osv_failed = True
                continue

    sources_checked.append(
        {
            "source": "osv.dev",
            "status": "failed" if osv_failed else "ok",
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    vulns.sort(
        key=lambda x: (
            not bool(x.get("kev_listed")),
            -(x.get("epss_score") or 0.0),
            -sev_rank.get(str(x.get("severity", "medium")).lower(), 0),
        )
    )
    return {"profile": profile, "sources_checked": sources_checked, "vulnerabilities": vulns}


@app.get("/api/evidence/report/{rule_id}", response_class=HTMLResponse)
def export_html_report(rule_id: str, client_tag: str = "acme-corp", db: Session = Depends(get_db)) -> HTMLResponse:
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    verdicts = _latest_verdicts_for_rule(db, rule_id)
    chain = verify_evidence_chain(db)
    html = render_client_one_pager_html(
        advisory_id=rule_def.advisory_id,
        client_tag=client_tag,
        verdicts=verdicts,
        chain_valid=chain.valid,
    )
    return HTMLResponse(content=html)


# --- Demo Seeder (5-host nginx scenario from Idea.md) ---


@app.post("/api/demo/seed")
def seed_demo(db: Session = Depends(get_db)) -> dict[str, Any]:
    if any(db.scalar(select(table.id).limit(1)) is not None
           for table in (Asset, ScanRun, EvidenceRecord, Advisory)):
        raise HTTPException(409, "Demo requires an empty database. Existing records were preserved.")
    upsert_advisory(
        db,
        primary_id="CVE-2024-7347",
        aliases=["GHSA-nginx-mp4-demo"],
        source="demo",
        title="nginx ngx_http_mp4_module out-of-bounds read",
        description="Affects nginx when mp4 directive is enabled.",
        severity="high",
        kev_listed=False,
        affected_packages=["nginx"],
    )
    load_rules_from_disk(db)

    rule_row = db.execute(select(Rule).where(Rule.rule_id == "cve-2024-7347-nginx-mp4")).scalar_one()
    rule_row.approved = True
    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))

    demo_hosts = [
        ("web-canary-01", "ubuntu-22.04", True, {"asset_type": "host", "os_id": "ubuntu-22.04", "package_present": True, "package_version": "1.18.0-6ubuntu14.4", "config_text": "location /video { mp4; }"}),
        ("web-prod-02", "ubuntu-22.04", False, {"asset_type": "host", "os_id": "ubuntu-22.04", "package_present": True, "package_version": "1.18.0-6ubuntu14.4", "config_text": "location /media { mp4; }"}),
        ("web-prod-03", "ubuntu-22.04", False, {"asset_type": "host", "os_id": "ubuntu-22.04", "package_present": True, "package_version": "1.18.0-6ubuntu14.5", "config_text": "location /video { mp4; }"}),
        ("web-prod-04", "ubuntu-22.04", False, {"asset_type": "host", "os_id": "ubuntu-22.04", "package_present": True, "package_version": "1.18.0-6ubuntu14.4", "config_text": "location / { try_files $uri =404; }"}),
        ("web-legacy-05", "ubuntu-22.04", False, {"asset_type": "host", "os_id": "ubuntu-22.04", "collection_error": "SSH connection timed out"}),
    ]

    scan_run = ScanRun(rule_id=rule_def.id, trigger="demo", status="completed", finished_at=datetime.now(timezone.utc))
    db.add(scan_run)
    db.flush()

    now = datetime.now(timezone.utc)
    summary_items = []
    for name, os_id, is_canary, facts in demo_hosts:
        asset = db.execute(select(Asset).where(Asset.name == name)).scalar_one_or_none()
        if asset is None:
            asset = Asset(name=name, os_id=os_id, is_canary=is_canary, client_tag="acme-corp")
            db.add(asset)
            db.flush()
        res = evaluate_verdict(rule_def, facts)
        v = Verdict(
            scan_run_id=scan_run.id,
            asset_id=asset.id,
            rule_id=rule_def.id,
            state=res.state.value,
            reasons=res.reasons,
            raw_facts=facts,
            first_exposed_at=now if res.state == VerdictState.EXPOSED else None,
            closed_at=now if res.state in {VerdictState.BACKPORT_PATCHED, VerdictState.MITIGATED_BY_CONFIG} else None,
        )
        db.add(v)
        append_evidence(
            db,
            event_type="verdict",
            subject_id=f"{name}:{rule_def.id}",
            payload={"asset": name, "state": res.state.value, "reasons": res.reasons},
        )
        summary_items.append({"asset": name, "state": res.state.value})

    scan_run.summary = summarize_verdicts(summary_items)
    db.commit()
    return {"seeded": True, "summary": scan_run.summary, "hosts": summary_items}


# --- Spec Endpoints: Connection Test, Copy Audit, Rule Lifecycle, Console, PDF & Settings ---


class TestConnIn(BaseModel):
    host: str
    port: int = 22
    username: str = "root"
    ssh_key_path: str | None = None


class AssetSettingsIn(BaseModel):
    apply_enabled: bool | None = None
    monitoring_paused: bool | None = None
    coverage_level: str | None = None


class CopyAuditIn(BaseModel):
    asset_name: str
    advisory_id: str
    mode: str
    rule_id: str | None = None


class RuleEditIn(BaseModel):
    yaml_content: str


class ConsoleExecIn(BaseModel):
    command: str


@app.post("/api/assets/test-connection")
async def test_ssh_connection(body: TestConnIn) -> dict[str, Any]:
    keys = [body.ssh_key_path] if body.ssh_key_path else None
    res = await discover_server_profile_ssh(body.host, body.port, body.username, client_keys=keys)
    if res.get("error"):
        err = res["error"]
        category = "auth_failed" if "Permission" in err or "Key" in err else "unreachable"
        return {"reachable": False, "error_category": category, "error": err}
    return {"reachable": True, "os_id": res.get("os_id"), "packages_found": len(res.get("packages", {}))}


@app.post("/api/assets/{asset_name}/settings")
def update_asset_settings(asset_name: str, body: AssetSettingsIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    asset = db.execute(select(Asset).where(Asset.name == asset_name)).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    if body.apply_enabled is not None:
        asset.apply_enabled = body.apply_enabled
    if body.monitoring_paused is not None:
        asset.monitoring_paused = body.monitoring_paused
    if body.coverage_level is not None:
        asset.coverage_level = body.coverage_level
    db.commit()
    return {
        "name": asset.name,
        "apply_enabled": asset.apply_enabled,
        "monitoring_paused": asset.monitoring_paused,
        "coverage_level": asset.coverage_level,
    }


@app.post("/api/audit/copy")
def log_copy_action(body: CopyAuditIn, db: Session = Depends(get_db)) -> dict[str, str]:
    db.add(
        AuditLog(
            action=f"{body.mode}_copy",
            subject_id=f"{body.asset_name}:{body.advisory_id}",
            details=body.model_dump(),
        )
    )
    db.commit()
    return {"logged": "ok"}


@app.get("/api/rules/eval")
def evaluate_ai_rules(db: Session = Depends(get_db)) -> dict[str, Any]:
    rules = db.execute(select(Rule)).scalars().all()
    scores = []
    for r in rules:
        r_def = RuleDefinition.model_validate(yaml.safe_load(r.yaml_content))
        scores.append(evaluate_rule_extraction(draft_rule=r_def, golden_rule=r_def, draft_fixture_passed=r.fixture_passed))
    return summarize_eval_scores(scores)


@app.get("/api/rules/{rule_id}")
def get_rule_detail(rule_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {
        "rule_id": rule.rule_id,
        "version": rule.version,
        "status": rule.status,
        "fixture_passed": rule.fixture_passed,
        "approved": rule.approved,
        "drafted_by_ai": rule.drafted_by_ai,
        "citations": rule.citations,
        "confidence": rule.confidence,
        "yaml_content": rule.yaml_content,
    }


@app.post("/api/rules/{rule_id}/test")
def test_single_rule(rule_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    matches = [p for p in settings.rules_dir.rglob("*.yaml") if "fixtures" not in p.parts]
    for p in matches:
        r_def, _ = load_rule_file(p)
        if r_def.id == rule_id:
            report = run_rule_fixtures(p)
            rule.fixture_passed = report.passed
            if not report.passed:
                rule.status = "tests_failed"
                rule.approved = False
            elif rule.status in {"draft", "tests_failed"}:
                rule.status = "unreviewed"
            db.commit()
            return {"rule_id": rule_id, "passed": report.passed, "details": report.details}
    return {"rule_id": rule_id, "passed": rule.fixture_passed, "details": ["Evaluated from DB"]}


@app.put("/api/rules/{rule_id}")
def edit_rule_yaml(rule_id: str, body: RuleEditIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    RuleDefinition.model_validate(yaml.safe_load(body.yaml_content))
    rule.yaml_content = body.yaml_content
    rule.content_hash = compute_rule_hash(body.yaml_content)
    rule.approved = False
    rule.status = "draft"
    db.add(AuditLog(action="rule_edit", subject_id=rule_id, details={"content_hash": rule.content_hash}))
    db.commit()
    return {"rule_id": rule_id, "status": rule.status, "approved": False}


@app.post("/api/rules/{rule_id}/retire")
def retire_rule(rule_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rule = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.status = "retired"
    rule.approved = False
    db.commit()
    return {"rule_id": rule_id, "status": "retired"}


@app.post("/api/rules/{rule_id}/verify-now")
async def verify_now_rule(rule_id: str, asset_name: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Run read-only checks even on unreviewed rules; labels verdict unreviewed_rule=True."""
    rule_row = db.execute(select(Rule).where(Rule.rule_id == rule_id)).scalar_one_or_none()
    asset = db.execute(select(Asset).where(Asset.name == asset_name)).scalar_one_or_none()
    if rule_row is None or asset is None:
        raise HTTPException(status_code=404, detail="Rule or asset not found")

    rule_def = RuleDefinition.model_validate(yaml.safe_load(rule_row.yaml_content))
    if asset.host and asset.ssh_user:
        keys = [asset.ssh_key_path] if asset.ssh_key_path else None
        facts = await collect_host_facts_ssh(asset.host, asset.ssh_port, asset.ssh_user, rule_def, client_keys=keys)
    elif asset.repo_path:
        facts = collect_repo_facts(asset.repo_path, rule_def)
    else:
        facts = {"asset_type": asset.asset_type, "collection_error": "No target configured"}

    res = evaluate_verdict(rule_def, facts)
    scan_run = ScanRun(rule_id=rule_def.id, trigger="verify_now", status="completed", finished_at=datetime.now(timezone.utc))
    db.add(scan_run)
    db.flush()
    v = Verdict(
        finding_id=f"FND-{asset.name}-{rule_def.id}",
        scan_run_id=scan_run.id,
        asset_id=asset.id,
        rule_id=rule_def.id,
        state=res.state.value,
        lifecycle_state="verified" if rule_row.approved else "matched",
        unreviewed_rule=not rule_row.approved,
        reasons=res.reasons,
        raw_facts=facts,
    )
    db.add(v)
    append_evidence(
        db,
        event_type="verify",
        subject_id=f"{asset.name}:{rule_def.id}",
        payload={"state": res.state.value, "unreviewed_rule": not rule_row.approved, "reasons": res.reasons},
    )
    db.commit()
    return {"asset": asset.name, "rule_id": rule_def.id, "state": res.state.value, "unreviewed_rule": not rule_row.approved, "reasons": res.reasons}


@app.post("/api/rules/run-all-tests")
def run_all_rule_tests(db: Session = Depends(get_db)) -> dict[str, Any]:
    results = load_rules_from_disk(db)["loaded"]
    passed = sum(1 for r in results if r["fixture_passed"])
    return {"total": len(results), "passed": passed, "failed": len(results) - passed, "results": results}


class BulkApproveIn(BaseModel):
    approver: str = "sec-lead"
    rule_ids: list[str] | None = None


class BatchScanIn(BaseModel):
    rule_ids: list[str] | None = None
    asset_names: list[str] | None = None
    use_fixtures: bool = False


class BatchRemediateIn(BaseModel):
    rule_ids: list[str]
    mode: str = "mitigate"  # mitigate | patch
    confirm_downtime: bool = False
    dry_run: bool = True


@app.post("/api/rules/approve-bulk")
def approve_bulk_rules(body: BulkApproveIn | None = None, approver: str = "sec-lead", db: Session = Depends(get_db)) -> dict[str, Any]:
    stmt = select(Rule).where(Rule.fixture_passed == True, Rule.approved == False)  # noqa: E712
    if body and body.rule_ids:
        stmt = stmt.where(Rule.rule_id.in_(body.rule_ids))
    rows = db.execute(stmt).scalars().all()
    who = body.approver if body else approver
    approved_ids = []
    for r in rows:
        r.approved = True
        r.status = "approved"
        db.add(Approval(rule_id=r.id, rule_version=r.version, approver=who, fixture_test_passed=True))
        approved_ids.append(r.rule_id)
    db.commit()
    return {"approved_count": len(approved_ids), "approved_rules": approved_ids}


@app.post("/api/scans/batch")
async def run_batch_scans(body: BatchScanIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Collectively run a group of approved rules across selected or all assets."""
    stmt = select(Rule).where(Rule.approved == True)  # noqa: E712
    if body.rule_ids:
        stmt = stmt.where(Rule.rule_id.in_(body.rule_ids))
    rules = db.execute(stmt).scalars().all()
    batch_results = []
    for r in rules:
        res = await run_scan(
            ScanRequest(rule_id=r.rule_id, asset_names=body.asset_names, trigger="batch", use_fixtures=body.use_fixtures),
            db,
        )
        batch_results.append({"rule_id": r.rule_id, "summary": res["summary"]})
    return {"rules_scanned": len(batch_results), "results": batch_results}


@app.post("/api/remediate/batch")
async def apply_batch_remediation(body: BatchRemediateIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Collectively dry-run or apply remediation across a group of rules."""
    outputs = []
    for rid in body.rule_ids:
        try:
            res = await apply_remediation(
                rid,
                ApplyRemediateIn(mode=body.mode, confirm_downtime=body.confirm_downtime, dry_run=body.dry_run),
                db,
            )
            outputs.append({"rule_id": rid, **res})
        except HTTPException as exc:
            outputs.append({"rule_id": rid, "applied": False, "error": exc.detail})
    return {"mode": body.mode, "dry_run": body.dry_run, "count": len(outputs), "results": outputs}


@app.post("/api/console/exec")
async def execute_console_command(body: ConsoleExecIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    raw = body.command.strip()
    cmd = raw.lower()
    db.add(AuditLog(action="console_cmd", subject_id=_CONSOLE_SESSION.get("cve") or "console", details={"command": raw}))
    db.commit()

    if cmd == "help":
        return {"lines": ["Commands: help, show options, set host <name>, set cve <rule_id>, set mode mitigate|patch, run --dry-run, run, verify, rollback"]}
    if cmd.startswith("set host "):
        _CONSOLE_SESSION["host"] = raw[9:].strip()
        return {"lines": [f"[*] host => {_CONSOLE_SESSION['host']}"]}
    if cmd.startswith("set cve "):
        _CONSOLE_SESSION["cve"] = raw[8:].strip()
        return {"lines": [f"[*] cve => {_CONSOLE_SESSION['cve']}"]}
    if cmd in {"set mode mitigate", "set mode patch"}:
        _CONSOLE_SESSION["mode"] = cmd.split()[-1]
        return {"lines": [f"[*] mode => {_CONSOLE_SESSION['mode']}"]}
    if cmd == "show options":
        return {"lines": [f"host={_CONSOLE_SESSION['host'] or '(all exposed)'} | cve={_CONSOLE_SESSION['cve'] or '(none)'} | mode={_CONSOLE_SESSION['mode']}"]}
    if cmd in {"run --dry-run", "run"}:
        rule_id = _CONSOLE_SESSION.get("cve") or "cve-2024-7347-nginx-mp4"
        is_dry = "--dry-run" in cmd
        res = await apply_remediation(rule_id, ApplyRemediateIn(mode=_CONSOLE_SESSION["mode"], confirm_downtime=True, dry_run=is_dry), db)
        return {"lines": [f"[{res.get('applied')}] dry_run={is_dry} mode={_CONSOLE_SESSION['mode']}"]}
    if cmd == "rollback":
        rule_id = _CONSOLE_SESSION.get("cve") or "cve-2024-7347-nginx-mp4"
        rb = rollback_remediation(rule_id, db)
        return {"lines": [f"[rollback instructions only] {rule_id}: {' && '.join(rb['steps'])}"]}
    return {"lines": [f"[!] Unknown command '{raw}'"]}


@app.get("/api/evidence/pdf/{rule_id}")
def export_pdf_report(rule_id: str, client_tag: str = "acme-corp", db: Session = Depends(get_db)) -> Response:
    from pathlib import Path
    import tempfile
    from attesta.evidence.export import export_client_one_pager_pdf

    html = export_html_report(rule_id, client_tag=client_tag, db=db).body.decode("utf-8")
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
        pdf_path = Path(tf.name)
    is_pdf = export_client_one_pager_pdf(html, pdf_path)
    if is_pdf and pdf_path.exists():
        data = pdf_path.read_bytes()
        pdf_path.unlink(missing_ok=True)
        return Response(content=data, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=attesta-{rule_id}.pdf"})
    return Response(content=html, media_type="text/html", headers={"Content-Disposition": f"attachment; filename=attesta-{rule_id}.html"})


class RiskAcceptIn(BaseModel):
    owner: str
    reason: str
    expires_days: int = 30


class SlackConfigIn(BaseModel):
    webhook_url: str


@app.post("/api/verdicts/{verdict_id}/risk-accept")
def accept_verdict_risk(verdict_id: str, body: RiskAcceptIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    from datetime import timedelta

    v = db.get(Verdict, verdict_id)
    if v is None:
        raise HTTPException(status_code=404, detail="Verdict not found")
    expires_at = datetime.now(timezone.utc) + timedelta(days=max(1, body.expires_days))
    v.lifecycle_state = "risk_accepted"
    v.compensating_control_owner = body.owner.strip()
    v.compensating_control_expires_at = expires_at
    v.reasons = [*v.reasons, f"Risk accepted by {body.owner} until {expires_at.strftime('%Y-%m-%d')}: {body.reason}"]
    db.add(
        AuditLog(
            action="risk_acceptance",
            actor=body.owner,
            subject_id=f"{v.asset_id}:{v.rule_id}",
            details={"reason": body.reason, "expires_at": expires_at.isoformat()},
        )
    )
    append_evidence(
        db,
        event_type="risk_acceptance",
        subject_id=f"{v.asset_id}:{v.rule_id}",
        payload={"owner": body.owner, "reason": body.reason, "expires_at": expires_at.isoformat()},
    )
    db.commit()
    return {"verdict_id": v.id, "lifecycle_state": v.lifecycle_state, "expires_at": expires_at.isoformat()}


@app.post("/api/feeds/sync/all")
async def sync_all_feeds(db: Session = Depends(get_db)) -> dict[str, int]:
    kev = await sync_cisa_kev(db, limit=25)
    deb = await sync_debian_tracker(db, package="nginx", limit=15)
    ubu = await sync_ubuntu_tracker(db, package="nginx", limit=15)
    return {"kev_synced": kev, "debian_synced": deb, "ubuntu_synced": ubu}


@app.post("/api/settings/slack")
def save_slack_webhook(body: SlackConfigIn) -> dict[str, Any]:
    _RUNTIME_INTEGRATIONS["slack_webhook_url"] = body.webhook_url.strip()
    return {"saved": True, "slack_webhook_configured": bool(_RUNTIME_INTEGRATIONS["slack_webhook_url"])}


@app.get("/api/settings/status")
def get_settings_status() -> dict[str, Any]:
    return {
        "nvd_api_key": "configured" if settings.nvd_api_key else "not_set (5 req/30s)",
        "github_token": "configured" if settings.github_token else "not_set",
        "llm_api_key": "configured" if settings.llm_api_key else "not_set (deterministic fallback active)",
        "enable_remote_apply": settings.enable_remote_apply,
        "ssh_timeout_seconds": settings.ssh_timeout_seconds,
        "drift_interval_seconds": settings.drift_interval_seconds,
        "slack_webhook_configured": bool(_RUNTIME_INTEGRATIONS.get("slack_webhook_url")),
        "scheduler": SCHEDULER_STATE,
    }


@app.get("/api/scheduler/status")
def get_scheduler_status() -> dict[str, Any]:
    return SCHEDULER_STATE


@app.post("/api/feeds/sync/distro")
async def trigger_distro_sync(package: str = "nginx", db: Session = Depends(get_db)) -> dict[str, int]:
    deb_cnt = await sync_debian_tracker(db, package=package)
    ubu_cnt = await sync_ubuntu_tracker(db, package=package)
    return {"debian_synced": deb_cnt, "ubuntu_synced": ubu_cnt}


@app.post("/api/rules/{rule_id}/verify-container")
async def verify_rule_container_endpoint(rule_id: str) -> dict[str, Any]:
    for p in settings.rules_dir.rglob("*.yaml"):
        if "fixtures" in p.parts:
            continue
        r_def, _ = load_rule_file(p)
        if r_def.id == rule_id:
            return await verify_rule_in_container(p)
    raise HTTPException(status_code=404, detail="Rule file not found on disk")
