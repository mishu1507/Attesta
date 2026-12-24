import http.client
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from attesta import db, fleet, protection
from attesta.config import settings
from attesta.evidence.identity import read_key
from attesta.models import EvidenceRecord


@pytest.fixture
def pair(tmp_path, monkeypatch):
    engines = [create_engine("sqlite:///" + (tmp_path / f"{n}.db").as_posix()) for n in range(2)]
    for engine in engines:
        db.Base.metadata.create_all(engine)
    root = tmp_path / "input"
    root.mkdir()
    (root / "private-name").write_text("ordinary")
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "node.key")
    with sessionmaker(bind=engines[0], expire_on_commit=False)() as node:
        protection.cycle(node, root, recurring=True)
        signed = fleet.prepare(node, "west-01")
        key = read_key(settings.evidence_key_path)
        public = key.public_key().public_bytes_raw().hex()
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "hub.key")
    factory = sessionmaker(bind=engines[1], expire_on_commit=False)
    monkeypatch.setattr(db, "SessionLocal", factory)
    with factory() as hub:
        fleet.enroll(hub, "west-01", public, "web", "stage")
        yield hub, signed, key
    for engine in engines:
        engine.dispose()


def test_fleet_batches_and_gate(pair, tmp_path, monkeypatch):
    import json
    from contextlib import nullcontext
    from typer.testing import CliRunner
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    hub, envelope, key = pair
    monkeypatch.setattr(fleet, "session", lambda: nullcontext(hub))
    runner = CliRunner()

    def run(*args, code=0):
        result = runner.invoke(fleet.app, list(args))
        hub.rollback()
        assert result.exit_code == code, (result.output, result.exception)
        return result.output

    path = tmp_path / "list.jsonl"
    entries = [dict(name=f"east-{i}", group="api", environment="stage",
                    public=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
               for i in range(2)]
    path.write_text("\n".join(map(json.dumps, entries)))
    assert not json.loads(run("enroll-batch", str(path)))["applied"]
    assert len(fleet.dashboard(hub)["servers"]) == 1
    run("enroll-batch", str(path), "--apply")
    assert len(fleet.dashboard(hub)["servers"]) == 3
    run("status", "--gate", "--group", "absent", code=3)
    run("status", "--gate", code=3)
    raw = envelope.model_dump_json().encode()
    with pytest.raises(ValueError, match="Duplicate"):
        fleet.accept_many(hub, [raw, raw])
    hub.rollback()
    assert all(r["status"] == "waiting" for r in fleet.dashboard(hub)["servers"])
    path.write_bytes(raw)
    run("import-batch", str(path))
    run("move", "west-01", "new", "test")
    run("status", "--require-recurring", "--group", "new")
    envelope.report.sequence += 1
    envelope.report.recurring = False
    envelope.signature = key.sign(envelope.report.message()).hex()
    fleet.accept(hub, envelope.model_dump_json().encode())
    assert "one-time" in run("status", "--require-recurring", "--group", "new", code=3)
    run("revoke", "west-01")
    run("status", "--gate", "--group", "new", code=3)


def test_fleet_enrollment_and_replay(pair):
    hub, envelope, key = pair
    assert fleet.dashboard(hub)["servers"][0]["status"] == "waiting"
    raw = envelope.model_dump_json().encode()
    assert b"private-name" not in raw and b"input" not in raw
    with pytest.raises(ValueError):
        fleet.enroll(hub, "west-02", key.public_key().public_bytes_raw().hex(), "web", "stage")
    hub.rollback()
    for data in [raw.replace(b'"ok"', b'"review"'), raw.replace(b"west-01", b"west-99"),
                 b" " * (fleet.LIMIT+1), b"{}", raw.replace(b'"metrics":', b'"path":"x","metrics":')]:
        with pytest.raises(ValueError):
            fleet.accept(hub, data)
        hub.rollback()
    fleet.accept(hub, raw)
    assert fleet.dashboard(hub)["servers"][0]["status"] == "current"
    with pytest.raises(ValueError, match="Duplicate"):
        fleet.accept(hub, raw)
    hub.rollback()
    fleet.save(hub, "policy", "web", dict(group="web", environment="stage", required=["malware","backup"], max_age=60))
    row = fleet.dashboard(hub)["servers"][0]
    assert row["missing"] == ["backup"] and row["status"] == "incomplete"
    fleet.save(hub, "revoke", "west-01", {})
    assert fleet.dashboard(hub)["servers"][0]["status"] == "revoked"
    with pytest.raises(ValueError, match="active enrollment"):
        fleet.accept(hub, raw)


def test_age_and_integrity(pair, monkeypatch):
    hub, envelope, _ = pair
    fleet.accept(hub, envelope.model_dump_json().encode())
    monkeypatch.setattr(fleet, "time", type("Clock", (), {"time": lambda: envelope.report.completed+90000}))
    assert fleet.dashboard(hub)["servers"][0]["status"] == "overdue"
    with pytest.raises(ValueError, match="time window"):
        fleet.accept(hub, envelope.model_dump_json().encode())
    hub.scalar(select(EvidenceRecord).where(EvidenceRecord.event_type=="fleet_report")).payload = {}
    hub.commit()
    with pytest.raises(ValueError, match="verification"):
        fleet.dashboard(hub)


def test_offline_policy_pin_and_scope(pair):
    hub, _, agent = pair
    fleet.save(hub, "policy", "web", dict(group="web", environment="stage", required=["malware","backup"], max_age=60))
    bundle = fleet.signed_policy(hub, "web", "stage")
    raw = bundle.model_dump_json().encode()
    public = read_key(settings.evidence_key_path).public_key().public_bytes_raw().hex()
    other = agent.public_key().public_bytes_raw().hex()
    assert fleet.check_policy(raw, public, "web", "stage", 1).max_age == 60
    for data, key, env, revision in [(raw, other, "stage", 1), (raw, public, "production", 1),
                                     (raw.replace(b"backup", b"malware"), public, "stage", 1),
                                     (raw, public, "stage", bundle.policy.revision + 1)]:
        with pytest.raises(ValueError):
            fleet.check_policy(data, key, "web", env, revision)


def test_worker_digest_and_missed_cycle(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "identity.key")
    root = tmp_path / "root"
    root.mkdir()
    (root / "file").write_text("ordinary")
    engine = create_engine("sqlite://")
    db.Base.metadata.create_all(engine)
    with sessionmaker(bind=engine, expire_on_commit=False)() as conn:
        result = protection.cycle(conn, root, recurring=True, interval=60)
        protection.cycle(conn, root, recurring=False)
        now = datetime.fromisoformat(result["completed"])
        assert not protection.worker_status(conn, 100, now)["overdue"]
        assert protection.worker_status(conn, 100, now + timedelta(hours=1))["overdue"]
        before = datetime(2026, 1, 4, 12, tzinfo=timezone.utc)
        for e in conn.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type == protection.EVENT)):
            e.created_at = before
        conn.commit()
        for _ in range(2):
            protection.archive_periods(conn, before + timedelta(days=1))
            conn.commit()
        digests = conn.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type=="protection_digest")).all()
        assert sorted((e.payload["days"], e.payload["cycles"]) for e in digests) == [(1,2),(7,2)]
    engine.dispose()


def certificates(folder):
    now = datetime.now(timezone.utc)
    def issue(name, issuer=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
                   .issuer_name(issuer[0].subject if issuer else subject)
                   .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=2))
                   .not_valid_after(now+timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None),critical=True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),critical=False)
        certificate = builder.sign(issuer[1] if issuer else key, hashes.SHA256())
        (folder/name).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        if issuer:
            private = folder/(name+".key")
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            private.chmod(0o600)
        return certificate, key
    ca = issue("ca")
    issue("localhost", ca)
    issue("node", ca)


def test_mtls_loopback(pair, tmp_path):
    hub, envelope, _ = pair
    certificates(tmp_path)
    config = uvicorn.Config(fleet.receiver(), ssl_ca_certs=str(tmp_path/"ca"),
                            ssl_certfile=str(tmp_path/"localhost"), ssl_keyfile=str(tmp_path/"localhost.key"),
                            ssl_cert_reqs=ssl.CERT_REQUIRED, log_level="error", ws="none")
    server = uvicorn.Server(config)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
        thread = threading.Thread(target=server.run, kwargs={"sockets":[sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            connection = http.client.HTTPSConnection("localhost", port, timeout=4,
                         context=ssl.create_default_context(cafile=str(tmp_path/"ca")))
            with pytest.raises((OSError, http.client.HTTPException)):
                connection.request("POST","/report",envelope.model_dump_json())
                connection.getresponse()
            connection.close()
            receipt = fleet.deliver("localhost",port,tmp_path/"ca",tmp_path/"node",tmp_path/"node.key",envelope)
            assert receipt["accepted"] == "west-01"
            assert len(fleet.dashboard(hub)["servers"][0]["history"]) == 1
        finally:
            server.should_exit = True
            thread.join(10)
