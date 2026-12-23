"""Local readiness checks. Never return credentials, paths or driver errors."""
from sqlalchemy import select
from attesta.config import settings
from attesta.db import SessionLocal, init_db
from attesta.models import EvidenceRecord
from attesta.private_file import read_private


def storage_ready(db):
    last = db.scalar(select(EvidenceRecord.sequence).order_by(EvidenceRecord.sequence.desc()).limit(1))
    from attesta.evidence.identity import read_key
    if settings.evidence_key_path.exists():
        try:
            key = read_key(settings.evidence_key_path)
            if last:
                import base64
                row = db.scalar(select(EvidenceRecord).where(EvidenceRecord.sequence == last))
                key.public_key().verify(base64.b64decode(row.signature), row.record_hash.encode())
        except Exception:
            return False
    try:
        read_private(settings.admin_password_file)
    except (OSError, ValueError):
        return False
    return last is None or settings.evidence_key_path.is_file()


def diagnostics():
    from attesta.evidence.ledger import verify_evidence_chain
    from attesta.malware.scanner import compile_rules
    from attesta.rules.loader import run_rule_fixtures
    checks = {}
    try:
        init_db()
        with SessionLocal() as db:
            checks["database"] = "ok"
            result = verify_evidence_chain(db)
            if settings.evidence_key_path.exists() and result.valid:
                from attesta.evidence.identity import fingerprint, read_key
                checks["signer_sha256"] = fingerprint(read_key(settings.evidence_key_path).public_key())
            checks["ledger"] = ("ok" if result.total_records else "empty") if result.valid else "failed"
    except Exception:
        checks["ledger" if "database" in checks else "database"] = "failed"
    try:
        compile_rules(None)
        checks["yara"] = "ok"
    except Exception:
        checks["yara"] = "failed"
    try:
        files = [p for p in settings.rules_dir.rglob("*.yaml") if "fixtures" not in p.parts]
        checks["rule_fixtures"] = ("ok" if all(run_rule_fixtures(p).passed for p in files) else "failed") if files else "missing"
    except Exception:
        checks["rule_fixtures"] = "failed"
    checks["remote_apply"] = "enabled" if settings.enable_remote_apply else "disabled"
    return dict(ready=not any(v in {"failed", "missing"} for v in checks.values()), checks=checks)
