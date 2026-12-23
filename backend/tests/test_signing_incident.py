from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from attesta.db import Base
from attesta.evidence import identity, rotation
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.models import EvidenceRecord, RevokedEvidence


def add(db, key):
    append_evidence(db, event_type="test", subject_id="fixture", payload={"n": 1}, key_path=key)
    db.commit()


@pytest.mark.parametrize("interrupt", [False, True])
def test_revoked_chain_and_recovery(tmp_path, monkeypatch, interrupt):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    key = tmp_path / "test.key"
    with Session(engine) as db:
        add(db, key)
        add(db, key)
        previous = key.read_bytes()
        signer = identity.fingerprint(identity.read_key(key).public_key())
        with pytest.raises(ValueError, match="not revoked"):
            rotation.rotate_exposed(db, key)
        monkeypatch.setattr(identity, "REVOKED", {signer})
        assert not verify_evidence_chain(db, key).valid
        with pytest.raises(ValueError, match="Revoked"):
            add(db, key)
        db.rollback()
        if interrupt:
            with monkeypatch.context() as patch:
                def interrupted(*args):
                    raise PermissionError("test interruption")
                patch.setattr(rotation.os, "replace", interrupted)
                with pytest.raises(PermissionError):
                    rotation.rotate_exposed(db, key)
            assert not verify_evidence_chain(db, key).valid
            db.rollback()
        result = rotation.rotate_exposed(db, key)
        assert result["untrusted_records"] == 2 and result["new_signer"] != signer
        assert len(db.scalars(select(RevokedEvidence)).all()) == 2
        add(db, key)
        assert verify_evidence_chain(db, key).valid
        assert db.scalars(select(EvidenceRecord.event_type).order_by(EvidenceRecord.sequence)).all() == [
            "signer_replaced", "test"]
        key.write_bytes(previous)
        assert not verify_evidence_chain(db, key).valid


def test_parallel_writers(tmp_path):
    engine = create_engine("sqlite:///" + (tmp_path / "concurrent.db").as_posix())
    Base.metadata.create_all(engine)
    path = tmp_path / "writer.key"

    def write(_):
        with Session(engine) as db:
            add(db, path)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(write, range(36)))
    with Session(engine) as db:
        result = verify_evidence_chain(db, path)
        assert result.valid and result.total_records == 36
    engine.dispose()


def test_private_release_inputs_blocked():
    from pathlib import Path
    from runpy import run_path
    unsafe = run_path(str(Path(__file__).resolve().parents[2] / "scripts" / "check_secrets.py"))["unsafe"]
    assert unsafe("data.bin", b"SQLite format 3\x00test")
    assert unsafe("notes.txt", b"-----BEGIN " + b"PRIVATE KEY-----")
    assert unsafe("keys/attesta.pending.key", b"")
    assert unsafe("data.sqlite-wal", b"")
    assert not unsafe("main.py", b"print(42)")


def test_restored_revoked_key_not_ready(tmp_path, monkeypatch):
    from attesta.config import settings
    from attesta.diagnostics import storage_ready
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    key = tmp_path / "test.key"
    monkeypatch.setattr(settings, "evidence_key_path", key)
    monkeypatch.setattr(settings, "admin_password_file", tmp_path / "admin.key")
    settings.admin_password_file.write_text("test-only")
    settings.admin_password_file.chmod(0o600)
    with Session(engine) as db:
        add(db, key)
        assert storage_ready(db)
        monkeypatch.setattr(identity, "REVOKED", {identity.fingerprint(identity.read_key(key).public_key())})
        assert not storage_ready(db)
    engine.dispose()
