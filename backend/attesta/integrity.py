"""Local signed integrity baselines. Changes are never accepted automatically."""
import os
import stat
import threading
import time
from collections import Counter
from pathlib import Path
from uuid import uuid4

import typer
from sqlalchemy import select
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from attesta.config import settings
from attesta.db import database_url
from attesta.evidence.ledger import append_evidence
from attesta.malware.commands import output, session, validate_ledger
from attesta.malware.scanner import MAX_ENTRIES, check_path, digest, snapshot
from attesta.models import EvidenceRecord

app = typer.Typer(help="Approve and monitor signed local directory baselines.")


def capture(directory):
    root = check_path(directory)
    reserved = [settings.quarantine_dir, settings.evidence_key_path, settings.admin_password_file,
                settings.yara_active_file]
    if database_url.get_backend_name() == "sqlite" and database_url.database:
        reserved.append(Path(database_url.database))
    if any(p.resolve().is_relative_to(root) for p in reserved):
        raise ValueError("Keep the ledger, identity, vault and managed rules outside this tree")
    entries, errors = {}, {}
    pending = [root]
    seen = 0
    while pending:
        path = pending.pop()
        seen += 1
        relative = path.relative_to(root).as_posix()
        try:
            check_path(path)
            info = path.lstat()
            directory_entry = stat.S_ISDIR(info.st_mode)
            if path == root and not directory_entry:
                raise ValueError("Baseline root must be a directory")
            item = {"type": "directory" if directory_entry else "file",
                    "mode": format(stat.S_IMODE(info.st_mode), "04o")}
            if os.name == "posix":
                item.update(uid=info.st_uid, gid=info.st_gid)
            if directory_entry:
                with os.scandir(path) as children:
                    for child in children:
                        if seen + len(pending) >= MAX_ENTRIES:
                            errors[relative] = "Entry limit reached"
                            break
                        pending.append(Path(child.path))
            else:
                item["sha256"] = digest(snapshot(path))
            end = path.lstat()
            if not os.path.samestat(info, end) or info.st_ctime_ns != end.st_ctime_ns:
                raise ValueError("Entry changed during assessment")
            entries[relative] = item
        except (OSError, ValueError) as exc:
            errors[relative] = str(exc)
    return dict(root=str(root), entries=entries, errors=errors)


def compare(baseline, current):
    old, new = baseline["entries"], current["entries"]
    changes = []
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path), new.get(path)
        if before == after:
            continue
        if after is None:
            if any(parent.as_posix() in current["errors"] for parent in (Path(path), *Path(path).parents)):
                continue
            kinds = ["deleted"]
        elif before is None:
            kinds = ["created"]
        elif after["type"] != before["type"]:
            kinds = ["replaced"]
        else:
            kinds = [label for key, label in (("sha256", "modified"), ("mode", "permissions"),
                     ("uid", "owner"), ("gid", "group")) if before.get(key) != after.get(key)]
        changes.append(dict(path=path, kinds=kinds, before=before, after=after))
    counts = dict(Counter(kind for c in changes for kind in c["kinds"]))
    return dict(status="incomplete" if current["errors"] else ("changed" if changes else "unchanged"),
                checked=len(new), changes=changes, counts=counts, errors=current["errors"])


def save(db, event, subject, data):
    append_evidence(db, event_type="integrity_" + event, subject_id=subject, payload=data)
    db.commit()


def lookup(db, identifier, kind):
    row = db.scalar(select(EvidenceRecord).where(EvidenceRecord.subject_id == identifier,
                    EvidenceRecord.event_type == "integrity_" + kind))
    if not row:
        raise ValueError(f"No {kind} for this baseline ID")
    return row.payload


def recorded(db, identifier, kind):
    return db.scalar(select(EvidenceRecord.id).where(EvidenceRecord.subject_id == identifier,
                     EvidenceRecord.event_type == "integrity_" + kind).limit(1)) is not None


def approved(db, identifier):
    validate_ledger(db)
    if recorded(db, identifier, "retired"):
        raise ValueError("This baseline has been retired")
    lookup(db, identifier, "approval")
    return lookup(db, identifier, "proposal")


@app.command("baseline")
def baseline(directory: Path):
    """Propose a complete directory inventory for review."""
    with session() as db:
        validate_ledger(db)
        data = capture(directory)
        if data["errors"]:
            output({"status": "incomplete", "errors": data["errors"]})
            raise typer.Exit(3)
        identifier = uuid4().hex
        save(db, "proposal", identifier, data)
        output(dict(baseline_id=identifier, **data))


@app.command("approve")
def approve(baseline_id: str, yes: bool = typer.Option(False, "--yes")):
    """Approve a reviewed proposal if its inventory still matches."""
    with session() as db:
        validate_ledger(db)
        if recorded(db, baseline_id, "approval"):
            raise ValueError("Already approved. Create a new proposal to replace it.")
        data = lookup(db, baseline_id, "proposal")
        if not yes:
            typer.confirm(f"Trust {len(data['entries'])} entries in {data['root']!r}?", abort=True)
        if capture(Path(data["root"])) != data:
            raise ValueError("Inventory changed or incomplete. Review a new baseline.")
        save(db, "approval", baseline_id, {"entries": len(data["entries"])})
        output({"baseline_id": baseline_id, "status": "approved"})


def check_once(identifier, previous=None):
    with session() as db:
        data = approved(db, identifier)
        result = compare(data, capture(Path(data["root"])))
        result["baseline_id"] = identifier
        if result != previous:
            save(db, "check", identifier, result)
            output(result)
        return result


@app.command("compare")
def diff(first: str, second: str):
    """Compare two signed inventories before approving an update."""
    with session() as db:
        validate_ledger(db)
        old = lookup(db, first, "proposal")
        new = lookup(db, second, "proposal")
        if old["root"] != new["root"]:
            raise ValueError("Choose inventories of the same root")
        output(compare(old, new))


@app.command("retire")
def retire(baseline_id: str, yes: bool = typer.Option(False, "--yes")):
    """Stop trusting a baseline while preserving all historical records."""
    with session() as db:
        approved(db, baseline_id)
        if not yes:
            typer.confirm("Retire this baseline for future checks and restores?", abort=True)
        save(db, "retired", baseline_id, {"status": "retired"})
        output({"baseline_id": baseline_id, "status": "retired"})


@app.command("check")
def check(baseline_id: str):
    """Compare the current tree with a specific approved baseline."""
    result = check_once(baseline_id)
    if result["errors"]:
        raise typer.Exit(3)
    if result["changes"]:
        raise typer.Exit(2)


class Dirty(FileSystemEventHandler):
    def __init__(self):
        self.signal = threading.Event()

    def on_any_event(self, event):
        if event.event_type in {"created", "modified", "deleted", "moved", "closed"}:
            self.signal.set()


@app.command("monitor")
def monitor(baseline_id: str, interval: int = typer.Option(300, min=1),
            realtime: bool = typer.Option(True, "--realtime/--scheduled-only")):
    """Check immediately, after filesystem changes and at regular intervals."""
    with session() as db:
        root = approved(db, baseline_id)["root"]
    dirty = Dirty()
    observer = Observer() if realtime else None
    if observer:
        observer.schedule(dirty, str(check_path(Path(root))), recursive=True)
        observer.start()
    previous = None
    heartbeat = 0
    try:
        while True:
            dirty.signal.clear()
            now = time.monotonic()
            if now >= heartbeat:
                previous = None
                heartbeat = now + interval
            previous = check_once(baseline_id, previous)
            if observer and not observer.is_alive():
                raise RuntimeError("File observer stopped")
            if dirty.signal.wait(max(0, heartbeat - time.monotonic())):
                time.sleep(0.35)
    finally:
        if observer:
            observer.stop()
            observer.join()


@app.command("history")
def history(limit: int = typer.Option(20, min=1, max=200)):
    """Show recent integrity events including previous and current metadata."""
    with session() as db:
        validate_ledger(db)
        rows = db.scalars(select(EvidenceRecord).where(EvidenceRecord.event_type.in_(
            ("integrity_proposal", "integrity_approval", "integrity_retired", "integrity_check")
        )).order_by(EvidenceRecord.sequence.desc()).limit(limit))
        output([dict(event=r.event_type, baseline_id=r.subject_id, time=r.created_at,
                     payload=r.payload) for r in rows])
