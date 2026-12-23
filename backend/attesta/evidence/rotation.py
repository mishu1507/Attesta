"""Offline incident recovery. No old signatures become trusted by the new signer."""
import base64
import os

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from attesta.evidence import identity
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.models import EvidenceRecord, RevokedEvidence


def rotate_exposed(db: Session, path):
    old_key = identity.read_key(path, for_retirement=True).public_key()
    old = identity.fingerprint(old_key)
    if old not in identity.REVOKED:
        raise ValueError("This signer is not revoked. Refusing to replace it.")
    pending = path.with_name(path.name + ".pending.key")
    conn = db.connection()
    if conn.dialect.name == "sqlite":
        conn.exec_driver_sql("BEGIN IMMEDIATE")
    elif conn.dialect.name == "postgresql":
        conn.exec_driver_sql("LOCK TABLE evidence_records IN ACCESS EXCLUSIVE MODE")
    rows = db.scalars(select(EvidenceRecord).order_by(EvidenceRecord.sequence)).all()
    if pending.exists():
        # A committed database transition can be resumed after a filesystem interruption.
        fresh = identity.fingerprint(identity.read_key(pending).public_key())
        if (len(rows) != 1 or rows[0].event_type != "signer_replaced"
                or rows[0].payload.get("new_signer") != fresh
                or rows[0].payload.get("revoked_signer") != old
                or not verify_evidence_chain(db, pending).valid):
            raise ValueError("Unmatched pending key. Preserve it and check the database backup.")
        result = rows[0].payload
    else:
        for record in rows:
            # Only identify the affected chain. A revoked signature cannot establish trust.
            old_key.verify(base64.b64decode(record.signature, validate=True), record.record_hash.encode())
            original = {col.name: getattr(record, col.name) for col in EvidenceRecord.__table__.columns}
            original["created_at"] = record.created_at.isoformat()
            db.add(RevokedEvidence(id=record.id, revoked_signer=old, original=original))
        db.flush()
        db.execute(delete(EvidenceRecord))
        fresh = identity.fingerprint(identity.generate(pending).public_key())
        result = dict(revoked_signer=old, new_signer=fresh, untrusted_records=len(rows))
        append_evidence(db, event_type="signer_replaced", subject_id=fresh,
                        payload=result, key_path=pending)
        if not verify_evidence_chain(db, pending).valid:
            raise ValueError("Replacement verification failed")
    db.commit()
    os.replace(pending, path)
    if not verify_evidence_chain(db, path).valid:
        raise ValueError("Post-rotation verification failed")
    return result
