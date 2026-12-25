"""Single local protection worker. No remote collection, automatic repairs or network alerts."""
import json
import platform
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import typer
import yara
from cryptography.exceptions import InvalidTag
from sqlalchemy import select

from attesta import hardening, integrity, recovery_sets
from attesta.config import settings
from attesta.db import database_url
from attesta.evidence.ledger import append_evidence
from attesta.malware import scanner
from attesta.malware.commands import finding_id, output, record, session, validate_ledger
from attesta.models import EvidenceRecord

app = typer.Typer(help="Run recurring local checks and review signed protection summaries.")
EVENT = "protection_cycle"


def quiet_at(window, now):
    if not window:
        return False
    try:
        start, end = [int(x) for x in window.split("-")]
        if not (0 <= start < 24 and 0 <= end < 24 and start != end):
            raise ValueError
    except ValueError:
        raise typer.BadParameter("Use two distinct UTC hours, e.g. 22-6")
    return start <= now.hour < end if start < end else now.hour >= start or now.hour < end


def fingerprint(data):
    return scanner.digest(json.dumps(data, sort_keys=True, default=str).encode())


def summarize(db, days, head=None, *, end=None):
    cutoff = (end or datetime.now(timezone.utc)) - timedelta(days=days)
    statement = select(EvidenceRecord).where(EvidenceRecord.event_type == EVENT,
                                             EvidenceRecord.created_at >= cutoff)
    if head is not None:
        statement = statement.where(EvidenceRecord.sequence <= head)
    if end is not None:
        statement = statement.where(EvidenceRecord.created_at < end)
    rows = db.scalars(statement.order_by(EvidenceRecord.sequence.desc()).execution_options(yield_per=100))
    result = dict(days=days, cycles=0, notifications=0, attention=0, incomplete=0, latest=None)
    for row in rows:
        data = row.payload
        result["latest"] = result["latest"] or data
        result["cycles"] += 1
        result["notifications"] += int(data["notify"])
        result["attention"] += int(bool(data["alerts"]))
        result["incomplete"] += int(bool(data["incomplete"]))
    return result


def archive_periods(db, now):
    """Finalize the previous UTC day and Monday-based week when a worker checks in."""
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    for days, end in [(1, today), (7, today - timedelta(days=today.weekday()))]:
        identifier = f"{days}d-{end.date()}"
        if db.scalar(select(EvidenceRecord.id).where(EvidenceRecord.event_type == "protection_digest",
                                                    EvidenceRecord.subject_id == identifier)):
            continue
        data = summarize(db, days, end=end)
        if data["cycles"]:
            data.pop("latest")
            data["end_utc"] = end.isoformat()
            append_evidence(db, event_type="protection_digest", subject_id=identifier, payload=data)


def worker_status(db, head, now=None):
    now = now or datetime.now(timezone.utc)
    rows = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type == EVENT,
                      EvidenceRecord.sequence <= head).order_by(EvidenceRecord.sequence.desc())
                      .execution_options(yield_per=100))
    for row in rows:
        item = row.payload
        if item.get("recurring"):
            due = datetime.fromisoformat(item["completed"]) + timedelta(seconds=item["interval"]*2+300)
            return dict(completed=item["completed"], due=due.isoformat(), overdue=now >= due)
    return None


@app.command("status")
def status():
    """Check for a missed recurring cycle. Exit 3 if no worker has checked in or it is late."""
    with session() as db:
        validate_ledger(db)
        head = db.scalar(select(EvidenceRecord.sequence).order_by(EvidenceRecord.sequence.desc()).limit(1))
        worker = worker_status(db, head or 0)
        output({"worker": worker})
        if not worker or worker["overdue"]:
            raise typer.Exit(3)


@app.command("summary")
def summary(days: int = typer.Option(1, min=1, max=7), archived: bool = typer.Option(False, "--archived")):
    """Summarize the last one to seven days, including quiet periods."""
    with session() as db:
        validate_ledger(db)
        if archived:
            records = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type == "protection_digest")
                                 .order_by(EvidenceRecord.sequence.desc()).limit(60))
            output([row.payload for row in records])
            return
        output(summarize(db, days))


def cycle(db, target, *, baseline=None, snapshot=None, services=(), linux=False,
          hashes=None, budget=300, interval=3600, quiet=None, recurring=False):
    validate_ledger(db)
    root = scanner.check_path(target)
    reserved = [settings.quarantine_dir, settings.evidence_key_path, settings.yara_active_file,
                settings.admin_password_file]
    if database_url.get_backend_name() == "sqlite" and database_url.database:
        reserved.append(Path(database_url.database))
    if any(p.resolve().is_relative_to(root) for p in reserved):
        raise ValueError("Choose a directory separate from Attesta state")
    scope = fingerprint([str(root), baseline, snapshot, sorted(services), linux])
    alerts, incomplete, signals, checks, metrics = [], [], {}, {}, {}

    def assess(name, operation):
        try:
            state, details = operation()
        except (ValueError, OSError, InvalidTag, yara.Error):
            db.rollback()
            state, details = "incomplete", "check failed"
        checks[name] = state
        if state != "ok":
            alerts.append(name)
            signals[name] = [state, details]
        if state == "incomplete":
            incomplete.append(name)

    def files():
        if not root.is_dir():
            raise ValueError("Protection directory unavailable")
        data = scanner.scan(root, hashes=scanner.load_hashes(hashes), budget_seconds=budget)
        data.update(scan_id=uuid4().hex, trigger="protection")
        record(db, "scan", data["scan_id"], data)
        metrics.update(scanned=data["scanned"], flagged=data["flagged"], reviewed=data["reviewed"])
        pending = sorted(finding_id(data, f) for f in data["files"] if f["matches"] and not f.get("review_until"))
        state = "incomplete" if data["status"] == "incomplete" else ("review" if pending else "ok")
        return state, [pending, data["errors"]]

    def tree():
        approved = integrity.approved(db, baseline)
        diff = integrity.compare(approved, integrity.capture(Path(approved["root"])))
        diff["baseline_id"] = baseline
        integrity.save(db, "check", baseline, diff)
        metrics["changed"] = len(diff["changes"])
        return ("ok" if diff["status"] == "unchanged" else diff["status"]), diff

    def host():
        if platform.system() != "Linux":
            raise ValueError("Linux required")
        report = hardening.local_report()
        append_evidence(db, event_type="hardening_assessment", subject_id=report["id"], payload=report)
        db.commit()
        metrics.update(failed=report["counts"].get("fail", 0), unknown=report["counts"].get("unknown", 0))
        issues = [c for c in report["checks"] if c["status"] != "pass"]
        return ("incomplete" if report["counts"].get("unknown") else ("review" if issues else "ok")), issues

    def drill():
        metrics["verified_files"] = recovery_sets.drill_set(db, snapshot)["files"]
        return "ok", None

    assess("malware", files)
    if baseline:
        assess("integrity", tree)
    if linux:
        assess("hardening", host)
    if snapshot:
        assess("backup", drill)
    for service in sorted(set(services)):
        state = recovery_sets.service_state(service)
        assess("service." + service, lambda: ("incomplete" if state == "unknown" else
                                             ("ok" if state == "active" else "review"), state))

    now = datetime.now(timezone.utc)
    muted = quiet_at(quiet, now)
    previous = db.scalar(select(EvidenceRecord).where(EvidenceRecord.event_type == EVENT,
                         EvidenceRecord.subject_id == scope).order_by(EvidenceRecord.sequence.desc()).limit(1))
    signature = fingerprint(signals)
    same = bool(previous and previous.payload["signature"] == signature and previous.payload["announced"])
    from attesta.alerts import windows
    silences = windows(db, int(now.timestamp()))
    eligible = any(name == "malware" and checks[name] == "review"
                   or ("all" not in silences and name not in silences) for name in alerts)
    notify = bool(eligible and not muted and not same)
    result = dict(id=uuid4().hex, completed=now.isoformat(), interval=interval, recurring=recurring, checks=checks, metrics=metrics,
                  alerts=alerts, incomplete=incomplete, signature=signature, quiet=muted,
                  notify=notify, announced=notify or same)
    archive_periods(db, now)
    append_evidence(db, event_type=EVENT, subject_id=scope, payload=result)
    db.commit()
    return result


@app.command("run")
def run(target: Path, once: bool = typer.Option(False, "--once"),
        interval: int = typer.Option(3600, min=60, max=86400),
        budget: int = typer.Option(300, min=1, max=86400),
        quiet_utc: str | None = typer.Option(None, "--quiet-utc"),
        baseline: str | None = None, snapshot: str | None = None,
        hashes: Path | None = None, linux: bool = typer.Option(False, "--hardening"),
        service: list[str] = typer.Option([], "--service")):
    """Check immediately, then wait between cycles. Use one worker per installation."""
    quiet_at(quiet_utc, datetime.now(timezone.utc))
    if set(service) - recovery_sets.SERVICES:
        raise typer.BadParameter("Unsupported local service")
    while True:
        with session() as db:
            result = cycle(db, target, baseline=baseline, snapshot=snapshot, services=service, linux=linux,
                           hashes=hashes, budget=budget, interval=interval, quiet=quiet_utc, recurring=not once)
        output(result)
        if once:
            if result["incomplete"]:
                raise typer.Exit(3)
            if result["alerts"]:
                raise typer.Exit(2)
            return
        time.sleep(interval)
