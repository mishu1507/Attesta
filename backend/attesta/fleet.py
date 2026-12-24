"""Signed, outbound-only protection reports. The hub never issues host commands."""
import json
import http.client
import re
import ssl
import time
from datetime import datetime
from pathlib import Path
from typing import Literal

import typer
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select

from attesta.config import settings
from attesta.evidence.identity import fingerprint, read_key, require_trusted
from attesta.evidence.ledger import append_evidence, verify_evidence_chain
from attesta.malware.commands import output, session
from attesta.malware.vault import private_write
from attesta.models import EvidenceRecord
from attesta.protection import EVENT
from attesta.recovery_sets import SERVICES

app = typer.Typer(help="Manage local enrollments and exchange signed health summaries.")
LABEL = r"^[a-z0-9][a-z0-9_.-]{0,62}$"
CHECKS = {"malware", "integrity", "backup", "hardening"} | {"service." + s for s in SERVICES}
LIMIT = 8192


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Report(Strict):
    name: str = Field(pattern=LABEL)
    sequence: int = Field(gt=0, le=2**63-1)
    completed: int = Field(gt=0)
    recurring: bool
    checks: dict[str, Literal["ok", "changed", "review", "incomplete"]]
    metrics: dict[Literal["scanned", "flagged", "reviewed", "failed", "unknown", "changed", "verified_files"], int]

    @model_validator(mode="after")
    def check_fields(self):
        if "malware" not in self.checks or set(self.checks) - CHECKS:
            raise ValueError("Invalid check names")
        if any(not 0 <= n <= 10**9 for n in self.metrics.values()):
            raise ValueError("Invalid count")
        return self

    def message(self):
        return b"attesta-fleet-v1\0" + json.dumps(self.model_dump(), sort_keys=True,
                                                   separators=(",", ":")).encode()


class Envelope(Strict):
    report: Report
    signature: str = Field(pattern="^[0-9a-f]{128}$")


class Policy(Strict):
    group: str = Field(pattern=LABEL)
    environment: str = Field(pattern=LABEL)
    required: list[str] = Field(min_length=1, max_length=len(CHECKS))
    max_age: int = Field(ge=60, le=86400)
    revision: int = Field(gt=0)
    issued: int = Field(gt=0)

    def message(self):
        return b"attesta-policy-v1\0" + json.dumps(self.model_dump(), sort_keys=True,
                                                 separators=(",", ":")).encode()


class SignedPolicy(Strict):
    policy: Policy
    signature: str = Field(pattern="^[0-9a-f]{128}$")


def bounded_read(path):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT+1)
    if len(raw) > LIMIT:
        raise ValueError("File exceeds fleet size limit")
    return raw


def label(value):
    if not re.fullmatch(LABEL, value):
        raise ValueError("Use lowercase letters, digits, dot, underscore or dash, up to 63 characters")
    return value


def head(db, writing=False):
    if writing:
        conn = db.connection()
        if conn.dialect.name == "sqlite" and not conn.connection.driver_connection.in_transaction:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        elif conn.dialect.name == "postgresql":
            conn.exec_driver_sql("SELECT pg_advisory_xact_lock(61723420)")
    chain = verify_evidence_chain(db)
    if not chain.valid:
        raise ValueError("Evidence verification failed")
    return chain.total_records


def state(db, writing=False):
    last = head(db, writing)
    members, policies = {}, {}
    events = db.scalars(select(EvidenceRecord).where(EvidenceRecord.sequence <= last,
        EvidenceRecord.event_type.in_(["fleet_enroll", "fleet_move", "fleet_revoke", "fleet_policy", "fleet_report"]))
        .order_by(EvidenceRecord.sequence).execution_options(yield_per=100))
    for row in events:
        name, data = row.subject_id, row.payload
        if row.event_type == "fleet_enroll":
            members[name] = dict(**data, revoked=False, history=[])
        elif row.event_type == "fleet_revoke":
            members[name]["revoked"] = True
        elif row.event_type == "fleet_move":
            members[name].update(data)
        elif row.event_type == "fleet_policy":
            policies[(data["environment"], data["group"])] = dict(**data, revision=row.sequence)
        elif name in members:
            history = members[name]["history"]
            history.append(data["report"])
            del history[:-12]
    return members, policies


def save(db, kind, name, data):
    append_evidence(db, event_type="fleet_" + kind, subject_id=name, payload=data)
    db.commit()


class Enrollment(Strict):
    name: str = Field(pattern=LABEL)
    public: str = Field(pattern="^[0-9a-f]{64}$")
    group: str = Field(pattern=LABEL)
    environment: str = Field(pattern=LABEL)


def enroll_many(db, entries, preview=False):
    members, _ = state(db, True)
    names = set(members)
    keys = {m["public"] for m in members.values()}
    results = []
    for entry in entries:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry.public))
        require_trusted(key)
        if entry.name in names or entry.public in keys:
            raise ValueError("Name or key previously enrolled. Use a fresh identity and name.")
        names.add(entry.name)
        keys.add(entry.public)
        results.append(dict(name=entry.name, fingerprint=fingerprint(key),
                            group=entry.group, environment=entry.environment))
    if not preview:
        for entry in entries:
            append_evidence(db, event_type="fleet_enroll", subject_id=entry.name,
                            payload=entry.model_dump(exclude={"name"}))
        db.commit()
    return results


def enroll(db, name, public, group, environment):
    entry = Enrollment(name=name, public=public, group=group, environment=environment)
    return enroll_many(db, [entry])[0]


def prepare(db, name):
    last = head(db)
    event = db.scalar(select(EvidenceRecord).where(EvidenceRecord.event_type == EVENT,
                      EvidenceRecord.sequence <= last).order_by(EvidenceRecord.sequence.desc()).limit(1))
    if not event:
        raise ValueError("Run attesta protect run first")
    data = event.payload
    report = Report(name=label(name), sequence=event.sequence, checks=data["checks"],
                    metrics=data.get("metrics", {}), recurring=data.get("recurring", False),
                    completed=int(datetime.fromisoformat(data["completed"]).timestamp()))
    key = read_key(settings.evidence_key_path)
    return Envelope(report=report, signature=key.sign(report.message()).hex())


def accept(db, raw):
    return accept_many(db, [raw])[0]


def accept_many(db, reports):
    envelopes = [decode_report(raw) for raw in reports]
    members, _ = state(db, True)
    for envelope in envelopes:
        verify_report(members, envelope)
        report = envelope.report
        members[report.name]["history"].append(report.model_dump())
    for envelope in envelopes:
        append_evidence(db, event_type="fleet_report", subject_id=envelope.report.name,
                        payload=envelope.model_dump())
    db.commit()
    return [dict(accepted=e.report.name, sequence=e.report.sequence) for e in envelopes]


def decode_report(raw):
    if len(raw) > LIMIT:
        raise ValueError("Oversized report")
    try:
        envelope = Envelope.model_validate_json(raw)
    except ValueError:
        raise ValueError("Invalid fleet envelope") from None
    return envelope


def verify_report(members, envelope):
    report = envelope.report
    if not -120 <= time.time() - report.completed <= 86400:
        raise ValueError("Report outside the permitted time window")
    member = members.get(report.name)
    if not member or member["revoked"]:
        raise ValueError("No active enrollment")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(member["public"]))
    require_trusted(key)
    try:
        key.verify(bytes.fromhex(envelope.signature), report.message())
    except InvalidSignature:
        raise ValueError("Signature rejected") from None
    if member["history"]:
        latest = member["history"][-1]
        if report.sequence <= latest["sequence"] or report.completed < latest["completed"]:
            raise ValueError("Duplicate or out-of-order report")


def dashboard(db):
    members, policies = state(db)
    now = int(time.time())
    rows = []
    for name, member in sorted(members.items()):
        group, env = member["group"], member["environment"]
        policy = policies.get((env, group), {"required": ["malware"], "max_age": 7500})
        latest = member["history"][-1] if member["history"] else None
        checks = latest["checks"] if latest else {}
        missing = sorted(set(policy["required"]) - set(checks))
        if member["revoked"]:
            status = "revoked"
        elif not latest:
            status = "waiting"
        elif now - latest["completed"] > policy["max_age"]:
            status = "overdue"
        elif missing or "incomplete" in checks.values():
            status = "incomplete"
        elif any(value != "ok" for value in checks.values()):
            status = "review"
        else:
            status = "current"
        rows.append(dict(name=name, group=group, environment=env, status=status, missing=missing,
                         max_age=policy["max_age"], required=policy["required"], history=member["history"]))
    return {"servers": rows}


@app.command("identity")
def identity():
    """Display the local public identity after the first signed record."""
    with session() as db:
        head(db)
        key = read_key(settings.evidence_key_path).public_key()
        output(dict(public=key.public_bytes_raw().hex(), fingerprint=fingerprint(key)))


@app.command("enroll")
def register(name: str, public: str, group: str = "default", environment: str = "production"):
    """Register a public key obtained through a trusted channel on the hub."""
    with session() as db:
        output(enroll(db, name, public, group, environment))


@app.command("enroll-batch")
def enroll_batch(source: Path, apply: bool = False):
    """Preview a trusted JSON Lines inventory. Use --apply after verifying fingerprints."""
    with session() as db:
        entries = []
        with source.open("rb") as stream:
            while line := stream.readline(1025):
                if len(line) > 1024 or len(entries) >= 500:
                    raise ValueError("Limit 500 lines of 1024 bytes each")
                try:
                    entries.append(Enrollment.model_validate_json(line))
                except ValueError:
                    raise ValueError(f"Invalid inventory line {len(entries)+1}") from None
        if not entries:
            raise ValueError("Empty inventory")
        output(dict(applied=apply, servers=enroll_many(db, entries, preview=not apply)))


@app.command("import-batch")
def import_batch(sources: list[Path]):
    """Accept up to 500 signed files in order, as one transaction."""
    with session() as db:
        if not 1 <= len(sources) <= 500:
            raise ValueError("Expected 1 to 500 reports")
        output(accept_many(db, (bounded_read(path) for path in sources)))


@app.command("move")
def move(name: str, group: str, environment: str):
    """Reassign an active member while preserving identity and report history."""
    with session() as db:
        members, _ = state(db, True)
        if name not in members or members[name]["revoked"]:
            raise ValueError("No active enrollment")
        scope = dict(group=label(group), environment=label(environment))
        save(db, "move", name, scope)
        output(dict(name=name, **scope))


@app.command("revoke")
def revoke(name: str):
    """Permanently retire an enrollment, retaining its history."""
    with session() as db:
        members, _ = state(db, True)
        if name not in members or members[name]["revoked"]:
            raise ValueError("No active enrollment")
        save(db, "revoke", name, {})
        output({"revoked": name})


@app.command("policy")
def policy(group: str, environment: str = "production", require: list[str] = typer.Option([], "--require"),
           max_age: int = typer.Option(7500, min=60, max=86400)):
    """Set hub-side coverage expectations. No instructions are sent to servers."""
    if set(require) - CHECKS:
        raise typer.BadParameter("Unknown required check")
    with session() as db:
        head(db, True)
        data = dict(group=label(group), environment=label(environment),
                    required=sorted(set(require) | {"malware"}), max_age=max_age)
        save(db, "policy", group, data)
        output(data)


def signed_policy(db, group, environment):
    _, policies = state(db)
    rule = policies.get((environment, group))
    if not rule:
        raise ValueError("No explicit policy for this group and environment")
    document = Policy(**rule, issued=int(time.time()))
    signature = read_key(settings.evidence_key_path).sign(document.message())
    return SignedPolicy(policy=document, signature=signature.hex())


def check_policy(raw, public, group, environment, minimum):
    try:
        bundle = SignedPolicy.model_validate_json(raw)
        document = bundle.policy
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
        require_trusted(key)
        key.verify(bytes.fromhex(bundle.signature), document.message())
    except (ValueError, InvalidSignature):
        raise ValueError("Invalid policy or untrusted signer") from None
    if (document.group != group or document.environment != environment
            or document.revision < minimum or set(document.required) - CHECKS
            or not -120 <= time.time()-document.issued <= 7*86400):
        raise ValueError("Check policy scope, age and revision")
    return document


@app.command("export-policy")
def export_policy(group: str, destination: Path, environment: str = "production"):
    """Sign the current policy for offline review. No executable settings are included."""
    with session() as db:
        bundle = signed_policy(db, group, environment)
        private_write(destination, bundle.model_dump_json().encode())
        output(bundle.policy.model_dump())


@app.command("verify-policy")
def verify_policy(source: Path, public: str, group: str, environment: str = "production",
                  minimum: int = typer.Option(1, min=1)):
    """Verify a policy against a separately trusted hub key without applying changes."""
    try:
        output(check_policy(bounded_read(source), public, group, environment, minimum).model_dump())
    except (OSError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1)


@app.command("export")
def export_report(name: str, destination: Path):
    """Write a signed report without overwriting an existing file."""
    with session() as db:
        private_write(destination, prepare(db, name).model_dump_json().encode())
        output({"exported": name})


@app.command("import")
def import_report(source: Path):
    """Verify and record a signed report on the hub."""
    with session() as db:
        output(accept(db, bounded_read(source)))


@app.command("status")
def status(group: str = "", environment: str = "", gate: bool = False,
           require_recurring: bool = False):
    """Use --gate to fail on unhealthy or empty active selections."""
    with session() as db:
        rows = dashboard(db)["servers"]
        selected = [row for row in rows if (not group or row["group"] == group)
                    and (not environment or row["environment"] == environment)]
        if not (gate or require_recurring):
            output(selected)
            return
        active = [r for r in selected if r["status"] != "revoked"]
        issues = {r["name"]: r["status"] if r["status"] != "current" else "one-time"
                  for r in active if r["status"] != "current" or
                  (require_recurring and not r["history"][-1]["recurring"])}
        output(dict(active=len(active), issues=issues))
        if not active or issues:
            raise typer.Exit(3)


def receiver():
    """Only serve this application through the certificate-required listener below."""
    from fastapi import FastAPI, HTTPException, Request
    from starlette.concurrency import run_in_threadpool
    from attesta.db import SessionLocal
    server = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def store(raw):
        with SessionLocal() as db:
            return accept(db, raw)

    @server.post("/report")
    async def receive(request: Request):
        if request.headers.get("content-type") != "application/json":
            raise HTTPException(415, "JSON required")
        raw = bytearray()
        async for part in request.stream():
            if len(raw) + len(part) > LIMIT:
                raise HTTPException(413, "Report too large")
            raw.extend(part)
        try:
            return await run_in_threadpool(store, bytes(raw))
        except ValueError:
            raise HTTPException(400, "Report rejected") from None

    return server


@app.command("listen")
def listen(ca: Path, cert: Path, key: Path, host: str = "127.0.0.1",
           port: int = typer.Option(9443, min=1, max=65535)):
    """Start a dedicated mutual-TLS receiver using your existing private CA."""
    import uvicorn
    from attesta.private_file import read_private
    with session() as db:
        head(db)
        read_private(key)
    uvicorn.run(receiver(), host=host, port=port, ssl_certfile=str(cert), ssl_keyfile=str(key),
                ssl_ca_certs=str(ca), ssl_cert_reqs=ssl.CERT_REQUIRED, proxy_headers=False,
                access_log=False, limit_concurrency=16, ws="none")


def deliver(host, port, ca, cert, key, envelope):
    from attesta.private_file import read_private
    read_private(key)
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    connection = http.client.HTTPSConnection(host, port, timeout=15, context=context)
    try:
        connection.request("POST", "/report", envelope.model_dump_json().encode(),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Hub rejected report (HTTP {response.status})")
        receipt = json.loads(response.read(1024))
        if receipt != dict(accepted=envelope.report.name, sequence=envelope.report.sequence):
            raise ValueError("Invalid receipt")
        return receipt
    except http.client.HTTPException as error:
        raise ValueError("Invalid hub response") from error
    finally:
        connection.close()


@app.command("publish")
def publish(name: str, host: str, ca: Path, cert: Path, key: Path,
            every: int | None = typer.Option(None, "--every", min=60, max=86400),
            port: int = typer.Option(9443, min=1, max=65535)):
    """Send the latest signed cycle over mutual TLS, optionally polling for new cycles."""
    sent = None
    while True:
        with session() as db:
            report = prepare(db, name)
        if report.report.sequence != sent:
            try:
                output(deliver(host, port, ca, cert, key, report))
                sent = report.report.sequence
            except (OSError, ValueError) as error:
                typer.echo(f"Publication failed: {error}", err=True)
                if every is None:
                    raise typer.Exit(1)
        if every is None:
            return
        time.sleep(every)
