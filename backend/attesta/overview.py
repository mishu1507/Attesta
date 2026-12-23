"""Shared, credential-free local status report for the CLI and dashboard."""
from datetime import timezone

from sqlalchemy import func, select

from attesta.evidence.ledger import verify_evidence_chain
from attesta.models import Asset, EvidenceRecord, RevokedEvidence, ScanRun, Verdict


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
        stamp = row.created_at
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return {"time": stamp.isoformat(), "id": row.subject_id,
                **{key: row.payload.get(key) for key in keys}}

    chain = verify_evidence_chain(db)
    return dict(assets=assets, unassessed=assets - assessed, verdicts=counts, jobs=running,
                ledger=dict(valid=chain.valid, records=chain.total_records,
                            archived_untrusted=db.scalar(select(func.count()).select_from(RevokedEvidence))),
                malware=last("malware_scan", ["scanned", "flagged", "status", "trigger"]),
                integrity=last("integrity_check", ["counts", "status"]),
                hardening=last("hardening_assessment", ["counts", "coverage"]),
                drill=last("recovery_drill", ["files", "verified"]))
