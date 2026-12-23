import os
import base64
import json
from hashlib import sha256
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.config import settings
from attesta.models import EvidenceRecord
from attesta.schemas import EvidenceVerifyOut

GENESIS_HASH = "0" * 64


def _load_or_create_signing_key(key_path: Path | None = None) -> Ed25519PrivateKey:
    path = key_path or settings.evidence_key_path
    if path.exists():
        raw = path.read_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
        assert isinstance(key, Ed25519PrivateKey)
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(pem)
    return key


def _canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_record_hash(
    sequence: int,
    event_type: str,
    subject_id: str,
    payload: dict[str, Any],
    feed_snapshot: dict[str, Any],
    prev_hash: str,
) -> str:
    body = _canonical_json(
        {
            "sequence": sequence,
            "event_type": event_type,
            "subject_id": subject_id,
            "payload": payload,
            "feed_snapshot": feed_snapshot,
            "prev_hash": prev_hash,
        }
    )
    return sha256(body).hexdigest()


def append_evidence(
    db: Session,
    *,
    event_type: str,
    subject_id: str,
    payload: dict[str, Any],
    feed_snapshot: dict[str, Any] | None = None,
    key_path: Path | None = None,
) -> EvidenceRecord:
    """Append a hash-chained, Ed25519-signed record to the evidence ledger."""
    stmt = select(EvidenceRecord).order_by(EvidenceRecord.sequence.desc()).limit(1)
    last = db.execute(stmt).scalar_one_or_none()

    next_seq = 1 if last is None else last.sequence + 1
    prev_hash = GENESIS_HASH if last is None else last.record_hash
    snapshot = feed_snapshot or {}

    record_hash = compute_record_hash(
        sequence=next_seq,
        event_type=event_type,
        subject_id=subject_id,
        payload=payload,
        feed_snapshot=snapshot,
        prev_hash=prev_hash,
    )
    if last and not (key_path or settings.evidence_key_path).exists():
        raise RuntimeError("Restore the original evidence signing key before appending")
    priv = _load_or_create_signing_key(key_path)
    if last:
        priv.public_key().verify(base64.b64decode(last.signature), last.record_hash.encode())
    sig_bytes = priv.sign(record_hash.encode("utf-8"))
    signature = base64.b64encode(sig_bytes).decode("ascii")

    rec = EvidenceRecord(
        sequence=next_seq,
        event_type=event_type,
        subject_id=subject_id,
        payload=payload,
        feed_snapshot=snapshot,
        prev_hash=prev_hash,
        record_hash=record_hash,
        signature=signature,
    )
    db.add(rec)
    db.flush()
    return rec


def verify_evidence_chain(db: Session, key_path: Path | None = None) -> EvidenceVerifyOut:
    """Verify hash chaining and Ed25519 signatures across the entire evidence ledger."""
    stmt = select(EvidenceRecord).order_by(EvidenceRecord.sequence.asc())
    records = db.execute(stmt).scalars().all()
    if not records:
        return EvidenceVerifyOut(valid=True, total_records=0)

    if not (key_path or settings.evidence_key_path).exists():
        return EvidenceVerifyOut(valid=False, total_records=len(records), reason="Missing signing key")
    priv = _load_or_create_signing_key(key_path)
    pub: Ed25519PublicKey = priv.public_key()

    expected_prev = GENESIS_HASH
    for idx, rec in enumerate(records, start=1):
        if rec.sequence != idx:
            return EvidenceVerifyOut(
                valid=False,
                total_records=len(records),
                broken_at_sequence=rec.sequence,
                reason=f"Sequence gap: expected {idx}, got {rec.sequence}",
            )
        if rec.prev_hash != expected_prev:
            return EvidenceVerifyOut(
                valid=False,
                total_records=len(records),
                broken_at_sequence=rec.sequence,
                reason="prev_hash mismatch (chain tampered)",
            )
        recomputed = compute_record_hash(
            sequence=rec.sequence,
            event_type=rec.event_type,
            subject_id=rec.subject_id,
            payload=rec.payload,
            feed_snapshot=rec.feed_snapshot,
            prev_hash=rec.prev_hash,
        )
        if recomputed != rec.record_hash:
            return EvidenceVerifyOut(
                valid=False,
                total_records=len(records),
                broken_at_sequence=rec.sequence,
                reason="record_hash mismatch (payload tampered)",
            )
        try:
            pub.verify(base64.b64decode(rec.signature), rec.record_hash.encode("utf-8"))
        except Exception:
            return EvidenceVerifyOut(
                valid=False,
                total_records=len(records),
                broken_at_sequence=rec.sequence,
                reason="Ed25519 signature verification failed",
            )
        expected_prev = rec.record_hash

    return EvidenceVerifyOut(valid=True, total_records=len(records))
