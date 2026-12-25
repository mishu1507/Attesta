"""Shared, credential-free local status report for the CLI and dashboard."""
from datetime import timezone

from sqlalchemy import func, select

from attesta.evidence.ledger import verify_evidence_chain
from attesta.models import Asset, EvidenceRecord, RevokedEvidence, ScanRun, Verdict


def timestamp(stamp):
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.isoformat()


def posture(history):
    """Keep unknowns in the denominator and compare only identical check sets."""
    if not history:
        return None
    latest = history[0]
    profile = latest.payload.get("profile")
    checks = latest.payload.get("checks", [])
    identifiers = sorted(c["id"] for c in checks)
    if not checks:
        return None
    trend = []
    for row in history:
        items = row.payload.get("checks", [])
        if row.payload.get("profile") != profile or sorted(c["id"] for c in items) != identifiers:
            continue
        passed = sum(c["status"] == "pass" for c in items)
        failed = sum(c["status"] == "fail" for c in items)
        trend.append(dict(time=timestamp(row.created_at), passed=passed, failed=failed,
                          unknown=len(items)-passed-failed))
    return dict(profile=profile, total=len(checks), trend=trend[::-1], checks=checks)


def overview(db):
    recent = select(
        Verdict.state, Verdict.asset_id,
        func.row_number().over(partition_by=(Verdict.asset_id, Verdict.rule_id),
                               order_by=(Verdict.created_at.desc(), Verdict.id.desc())).label("rank")
    ).join(Asset, Asset.id == Verdict.asset_id).subquery()
    latest = recent.c.rank == 1
    counts = dict(db.execute(select(recent.c.state, func.count()).where(latest)
                             .group_by(recent.c.state)).all())
    assets = db.scalar(select(func.count()).select_from(Asset))
    assessed = db.scalar(select(func.count(func.distinct(recent.c.asset_id))).where(latest))
    running = db.scalar(select(func.count()).select_from(ScanRun)
                        .where(ScanRun.status.in_(["queued", "running"])))

    def last(event, keys):
        row = db.scalar(select(EvidenceRecord).where(EvidenceRecord.event_type == event)
                        .order_by(EvidenceRecord.sequence.desc()).limit(1))
        if not row:
            return None
        return {"time": timestamp(row.created_at), "id": row.subject_id,
                **{key: row.payload.get(key) for key in keys}}

    chain = verify_evidence_chain(db)
    activity = db.execute(select(EvidenceRecord.sequence, EvidenceRecord.created_at, EvidenceRecord.event_type)
                          .order_by(EvidenceRecord.sequence.desc()).limit(12))
    events = [dict(sequence=n, time=timestamp(t), event=kind) for n, t, kind in activity]
    history = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type == "hardening_assessment",
                                                       EvidenceRecord.sequence <= chain.total_records)
                         .order_by(EvidenceRecord.sequence.desc()).limit(12)).all() if chain.valid else []
    protection = None
    if chain.valid:
        from attesta.protection import summarize, worker_status
        week = summarize(db, 7, chain.total_records)
        worker = worker_status(db, chain.total_records)
        if week["cycles"] or worker:
            protection = dict(week=week, day=summarize(db, 1, chain.total_records), worker=worker)
    from attesta.alerts import digest
    return dict(assets=assets, unassessed=assets - assessed, verdicts=counts, jobs=running,
                health_digest=digest(db),
                protection=protection,
                activity=events, posture=posture(history),
                ledger=dict(valid=chain.valid, records=chain.total_records,
                            archived_untrusted=db.scalar(select(func.count()).select_from(RevokedEvidence))),
                malware=last("malware_scan", ["scanned", "flagged", "status", "trigger", "hash_list_entries", "reviewed"]),
                integrity=last("integrity_check", ["counts", "status"]),
                hardening=last("hardening_assessment", ["counts", "coverage"]),
                drill=last("recovery_drill", ["files", "verified"]))
