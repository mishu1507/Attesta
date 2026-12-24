"""Single API worker, durable offline rechecks and normalized scan history."""
import asyncio
import logging
from collections import Counter
from datetime import datetime, timezone

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from attesta.db import SessionLocal, get_db
from attesta.models import Advisory, Asset, Rule, ScanRun, Verdict, EvidenceRecord
from attesta.evidence.ledger import append_evidence
from attesta.rules.schema import RuleDefinition
from attesta.verdicts.engine import evaluate_verdict

router = APIRouter(prefix="/api")
log = logging.getLogger(__name__)


@router.get("/session")
def session(request: Request):
    return {"role": request.state.role}


class Job(BaseModel):
    run_id: str


@router.get("/scans/history")
def history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
            run_id: str | None = None, db: Session = Depends(get_db)):
    query = select(ScanRun)
    if run_id:
        query = query.where(ScanRun.id == run_id)
    runs = db.scalars(query.order_by(ScanRun.started_at.desc(), ScanRun.id).offset(offset).limit(limit))
    return [dict(id=r.id, rule_id=r.rule_id, trigger=r.trigger, status=r.status,
                 started_at=r.started_at, finished_at=r.finished_at, requested_by=r.requested_by,
                 summary=r.summary, failure=r.failure) for r in runs]


@router.get("/findings")
def findings(run_id: str | None = None, state: str | None = None, asset: str | None = None,
             limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
             db: Session = Depends(get_db)):
    query = (select(Verdict, Asset.name, Advisory.severity, ScanRun.trigger)
             .join(Asset, Asset.id == Verdict.asset_id)
             .join(ScanRun, ScanRun.id == Verdict.scan_run_id)
             .outerjoin(Rule, Rule.rule_id == Verdict.rule_id)
             .outerjoin(Advisory, Advisory.id == Rule.advisory_id))
    if run_id:
        query = query.where(Verdict.scan_run_id == run_id)
    if state:
        query = query.where(Verdict.state == state)
    if asset:
        query = query.where(Asset.name == asset)
    rows = db.execute(query.order_by(Verdict.created_at.desc(), Verdict.id).offset(offset).limit(limit))
    return [dict(id=v.id, finding_id=f"{v.asset_id}:{v.rule_id}", engine="vulnerability",
                 rule_id=v.rule_id, asset=name, run_id=v.scan_run_id, state=v.state,
                 severity=severity or "unknown", observed_at=v.created_at, source=trigger,
                 lifecycle=v.lifecycle_state, reasons=v.reasons) for v, name, severity, trigger in rows]


@router.post("/jobs", status_code=202)
def submit(body: Job, request: Request, db: Session = Depends(get_db)):
    source = db.get(ScanRun, body.run_id)
    if not source or source.status != "completed" or not source.verdicts:
        raise HTTPException(400, "Choose a completed scan with observations")
    rule = db.scalar(select(Rule).where(Rule.rule_id == source.rule_id, Rule.approved.is_(True)))
    if not rule:
        raise HTTPException(409, "An approved rule is required")
    job = ScanRun(rule_id=source.rule_id, trigger="offline_recheck", status="queued",
                  requested_by=request.state.role,
                  summary={"source_run": source.id, "rule_hash": rule.content_hash})
    db.add(job)
    db.commit()
    return {"id": job.id, "status": job.status}


@router.post("/jobs/cancel")
def cancel(body: Job, db: Session = Depends(get_db)):
    count = db.execute(update(ScanRun).where(
        ScanRun.id == body.run_id, ScanRun.requested_by.is_not(None),
        ScanRun.status == "queued").values(status="cancelled", finished_at=datetime.now(timezone.utc))).rowcount
    if not count:
        raise HTTPException(409, "Only queued jobs can be cancelled")
    db.commit()
    return {"status": "cancelled"}


def recover_jobs():
    with SessionLocal.begin() as db:
        db.execute(update(ScanRun).where(ScanRun.requested_by.is_not(None),
                   ScanRun.status == "running").values(status="queued"))


def work_once():
    with SessionLocal.begin() as db:
        job_id = db.scalar(select(ScanRun.id).where(ScanRun.status == "queued",
                           ScanRun.requested_by.is_not(None)).order_by(ScanRun.started_at).limit(1))
        if not job_id or not db.execute(update(ScanRun).where(ScanRun.id == job_id,
                ScanRun.status == "queued").values(status="running")).rowcount:
            return False
    try:
        with SessionLocal.begin() as db:
            job = db.get(ScanRun, job_id)
            rule = db.scalar(select(Rule).where(Rule.rule_id == job.rule_id, Rule.approved.is_(True),
                             Rule.content_hash == job.summary["rule_hash"]))
            if not rule:
                raise ValueError("Rule changed")
            definition = RuleDefinition.model_validate(yaml.safe_load(rule.yaml_content))
            observations = db.scalars(select(Verdict).where(
                Verdict.scan_run_id == job.summary["source_run"], Verdict.rule_id == job.rule_id))
            results = []
            for item in observations:
                facts = item.raw_facts
                state = "unknown"
                if facts and not facts.get("collection_error"):
                    state = evaluate_verdict(definition, facts).state.value
                results.append(dict(observation=item.id, previous=item.state, state=state))
            if not results:
                raise ValueError("Source unavailable")
            job.summary = {**job.summary, "counts": dict(Counter(r["state"] for r in results)),
                           "results": results}
            append_evidence(db, event_type="offline_recheck", subject_id=job.id,
                            payload=dict(job.summary, requested_by=job.requested_by))
            job.status = "completed"
            job.finished_at = datetime.now(timezone.utc)
    except Exception:
        log.exception("Offline recheck failed for %s", job_id)
        with SessionLocal.begin() as db:
            db.execute(update(ScanRun).where(ScanRun.id == job_id).values(status="failed",
                       failure="Check source, approved rule and signing identity", finished_at=datetime.now(timezone.utc)))
    return True


async def worker(stop):
    while not stop.is_set():
        try:
            if await asyncio.to_thread(work_once):
                continue
        except Exception:
            log.exception("Queue unavailable")
        try:
            await asyncio.wait_for(stop.wait(), timeout=1)
        except asyncio.TimeoutError:
            pass

@router.get("/malware/history")
def malware_history(limit: int = Query(20, ge=1, le=50), offset: int = Query(0, ge=0),
                    db: Session = Depends(get_db)):
    """Read-only summaries. Paths and file operations stay on the local CLI."""
    events = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type.in_(
        ("malware_scan", "malware_quarantined", "malware_restored")
    )).order_by(EvidenceRecord.sequence.desc()).offset(offset).limit(limit))
    rows = []
    for event in events:
        data = event.payload
        names = {m["rule"] for f in data.get("files", []) for m in f["matches"]}
        rows.append(dict(event=event.event_type, id=event.subject_id, time=event.created_at,
                         status=data.get("status"), scanned=data.get("scanned"),
                           flagged=data.get("flagged"), reviewed=data.get("reviewed", 0), errors=len(data.get("errors", [])),
                         rules=sorted(names)[:20], sha256=data.get("sha256")))
    return rows


@router.get("/malware/quarantine")
def quarantine_log(limit: int = Query(10, ge=1, le=50), offset: int = Query(0, ge=0),
                   db: Session = Depends(get_db)):
    """Last recorded action per item, including interrupted requests. No file access."""
    events = ("malware_quarantine_requested", "malware_quarantined",
              "malware_restore_requested", "malware_restored")
    latest = select(func.max(EvidenceRecord.sequence)).where(
        EvidenceRecord.event_type.in_(events)).group_by(EvidenceRecord.subject_id)
    rows = db.scalars(select(EvidenceRecord).where(EvidenceRecord.sequence.in_(latest))
                      .order_by(EvidenceRecord.sequence.desc()).offset(offset).limit(limit+1)).all()
    return dict(more=len(rows) > limit, items=[
        dict(id=row.subject_id, time=row.created_at, state=row.event_type.removeprefix("malware_"),
             sha256=row.payload.get("sha256")) for row in rows[:limit]])


@router.get("/hardening/history")
def hardening_history(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    events = db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.event_type == "hardening_assessment"
    ).order_by(EvidenceRecord.sequence.desc()).limit(limit))
    return [dict(time=e.created_at, **e.payload) for e in events]


@router.get("/integrity/history")
def integrity_history(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    events = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type.in_(
        ("integrity_proposal", "integrity_approval", "integrity_retired", "integrity_check")
    )).order_by(EvidenceRecord.sequence.desc()).limit(limit))
    return [dict(sequence=e.sequence, time=e.created_at, baseline_id=e.subject_id,
                 event=e.event_type, status=e.payload.get("status"), counts=e.payload.get("counts", {}),
                 errors=len(e.payload.get("errors", {}))) for e in events]


@router.get("/recovery/history")
def recovery_history(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    events = db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.event_type.startswith("recovery_")
    ).order_by(EvidenceRecord.sequence.desc()).limit(limit))
    return [dict(sequence=e.sequence, time=e.created_at, id=e.subject_id,
                 source=e.payload.get("source") if e.event_type == "recovery_batch_plan" and e.payload.get("kind") == "tree" else None,
                 event=e.event_type.removeprefix("recovery_"), verified=e.payload.get("verified"))
            for e in events]


@router.get("/overview")
def local_overview(db: Session = Depends(get_db)):
    from attesta.overview import overview
    return overview(db)


@router.get("/fleet")
def fleet_status(db: Session = Depends(get_db)):
    from attesta.fleet import dashboard
    try:
        return dashboard(db)
    except ValueError:
        raise HTTPException(503, "Fleet evidence unavailable or invalid") from None


@router.get("/reports/findings")
def findings_report(search: str = "", state: str = "", severity: str = "", history: bool = False,
                    export: str = "", limit: int = Query(25, ge=1, le=200),
                    offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    from fastapi.responses import Response
    from attesta.reports import EXPORT_LIMIT, report, render
    data = report(db, search=search, state=state, severity=severity, history=history,
                  limit=EXPORT_LIMIT if export else limit, offset=0 if export else offset)
    if not export:
        return data
    try:
        body = render(data, export)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    mime = {"csv": "text/csv", "html": "text/html", "json": "application/json"}[export]
    return Response(body, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="attesta-findings.{export}"',
        "X-Content-Type-Options": "nosniff"})
