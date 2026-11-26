from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import yaml
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.collector.repo import collect_repo_facts
from attesta.collector.ssh import collect_host_facts_ssh, collect_remote_repo_facts_ssh
from attesta.config import settings
from attesta.db import get_db, init_db
from attesta.drift.monitor import run_drift_check
from attesta.evidence.export import build_csaf_document, build_openvex_document, render_client_one_pager_html
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.feeds.sync import sync_cisa_kev, sync_osv_for_package, upsert_advisory
from attesta.integrations.alerts import build_ticket_payload, send_slack_webhook
from attesta.integrations.nl_query import answer_natural_language_query
from attesta.models import (
    Advisory,
    Approval,
    Asset,
    AssetType,
    CompromiseSweep,
    EvidenceRecord,
    FeedSyncStatus,
    Rule,
    ScanRun,
    Verdict,
    VerdictState,
)
from attesta.rules.generator import auto_generate_rules_from_osv, draft_rule_with_ai, generate_version_rule
from attesta.rules.loader import compute_rule_hash, load_rule_file, run_rule_fixtures
from attesta.rules.schema import RuleDefinition
from attesta.runbooks.generator import apply_runbook_canary_first, generate_runbook, summarize_verdicts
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
    init_db()
    # Sync YAML rules from disk on startup so rule updates (e.g. mitigate_steps) are always reflected
    from attesta.db import SessionLocal
    with SessionLocal() as db:
        if settings.rules_dir.exists():
            for p in sorted(settings.rules_dir.rglob("*.yaml")):
                if "fixtures" not in p.parts:
                    _register_rule_file(db, p)
            db.commit()
    yield


app = FastAPI(title="Attesta API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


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
    dry_run: bool = True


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
        existing.yaml_content = raw
        existing.content_hash = r_hash
        existing.fixture_passed = report.passed
        existing.citations = rule_def.citations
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
    result = await apply_runbook_canary_first(
        rule_def,
        assets,
        mode=body.mode,
        confirm_downtime=body.confirm_downtime,
        dry_run=body.dry_run,
    )
    if result.get("applied"):
        append_evidence(
            db,
            event_type="remediate",
            subject_id=rule_id,
            payload={"dry_run": body.dry_run, "confirm_downtime": body.confirm_downtime, "log": result.get("execution_log", [])},
        )
        db.commit()
    return result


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


class NotifyIn(BaseModel):
    provider: str = "slack"  # slack, github, jira
    rule_id: str
    webhook_url: str | None = None


@app.post("/api/query")
def nl_query(body: NLQueryIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    return answer_natural_language_query(db, body.question, client_tag=body.client_tag)


@app.post("/api/collector/push")
def push_collector_facts(body: PushFactsIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    """No-SSH push collector endpoint: evaluates locally collected facts against an approved rule."""
    rule_row = db.execute(select(Rule).where(Rule.rule_id == body.rule_id)).scalar_one_or_none()
    if rule_row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if not rule_row.approved:
        raise HTTPException(status_code=400, detail="Rule must be approved before evaluating pushed facts")

    asset = db.execute(select(Asset).where(Asset.name == body.asset_name)).scalar_one_or_none()
    if asset is None:
        asset = Asset(
            name=body.asset_name,
            asset_type=str(body.facts.get("asset_type", "host")),
            os_id=body.facts.get("os_id"),
        )
        db.add(asset)
        db.flush()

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
