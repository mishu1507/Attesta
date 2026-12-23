"""Offline backup sets and reviewed multi-file recovery."""
import os
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from uuid import uuid4

import typer
from sqlalchemy import select

from attesta.integrity import approved, capture
from attesta.malware import vault
from attesta.malware.commands import output, session, validate_ledger
from attesta.malware.scanner import check_path, digest
from attesta.models import EvidenceRecord
from attesta.recovery import app, fetch, log, read, replace, seal, unseal

SERVICES = {"nginx", "apache2", "httpd", "postgresql", "mysql", "mariadb",
            "redis-server", "docker", "ssh", "sshd"}
FIXES = {
    "php.display_errors": ("display_errors", "Off"),
    "php.expose_php": ("expose_php", "Off"),
    "php.allow_url_include": ("allow_url_include", "Off"),
    "laravel.APP_DEBUG": ("APP_DEBUG", "false"),
}


def service_state(name):
    if name not in SERVICES:
        raise ValueError("Choose a supported local service: " + ", ".join(sorted(SERVICES)))
    try:
        result = subprocess.run(["/usr/bin/systemctl", "is-active", name + ".service"],
                                capture_output=True, timeout=8, text=True, stdin=subprocess.DEVNULL,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        state = result.stdout.strip()
        if state in {"active", "inactive", "failed", "activating", "deactivating"}:
            return state
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


@app.command("health")
def health(service: str):
    """Check a local service's systemd activation state without restarting it."""
    state = service_state(service)
    output(dict(service=service, state=state))
    if state != "active":
        raise typer.Exit(3 if state == "unknown" else 2)


def safe_join(root, relative):
    path = check_path(root / relative)
    if not path.is_relative_to(root) or path.relative_to(root).as_posix() != relative:
        raise ValueError("Invalid backup path")
    return path


def create_set(db, baseline):
    data = approved(db, baseline)
    root = Path(data["root"])
    if capture(root) != data:
        raise ValueError("Tree differs from the approved baseline; previous backups retained")
    files, dirs = {}, {}
    for rel, expected in data["entries"].items():
        if expected["type"] == "directory":
            dirs[rel] = expected
            continue
        path = safe_join(root, rel)
        meta, raw = read(path)
        if meta != expected:
            raise ValueError("File changed during backup")
        files[rel] = seal(meta, raw)
    if not files:
        raise ValueError("No regular files to back up")
    identifier = uuid4().hex
    payload = dict(baseline_id=baseline, files=files, directories=dirs, verified=True)
    log(db, "snapshot", identifier, payload)
    return dict(snapshot_id=identifier, files=len(files), directories=len(dirs), verified=True)


def get_set(db, identifier):
    validate_ledger(db)
    if fetch(db, "expired", identifier, False):
        raise ValueError("Backup set expired")
    return fetch(db, "snapshot", identifier)


def copy_out(group, destination):
    """Write private, non-executable copies into a fresh recovery directory."""
    for rel in sorted(group["directories"], key=lambda p: len(Path(p).parts)):
        if rel != ".":
            safe_join(destination, rel).mkdir(mode=0o700)
    for rel, blob in group["files"].items():
        path = safe_join(destination, rel)
        vault.private_write(path, unseal(blob))
        if read(path)[0]["sha256"] != blob["sha256"]:
            raise ValueError("Restored file hash mismatch")


def drill_set(db, identifier):
    group = get_set(db, identifier)
    with tempfile.TemporaryDirectory(prefix="attesta-drill-") as directory:
        copy_out(group, Path(directory).resolve())
    result = dict(snapshot_id=identifier, files=len(group["files"]), verified=True)
    log(db, "drill", identifier, result)
    return result


@app.command("snapshot")
def snapshot(baseline_id: str):
    """Save an encrypted copy of all approved files, refusing drift."""
    with session() as db:
        output(create_set(db, baseline_id))


@app.command("drill")
def drill(snapshot_id: str):
    """Restore to a temporary directory and verify every file hash."""
    with session() as db:
        output(drill_set(db, snapshot_id))


@app.command("restore-copy")
def restore_copy(snapshot_id: str, destination: Path):
    """Recover verified data into a new directory without changing the source tree."""
    with session() as db:
        group = get_set(db, snapshot_id)
        destination = check_path(destination)
        destination.mkdir(mode=0o700)
        copy_out(group, destination)
        result = dict(snapshot_id=snapshot_id, files=len(group["files"]), verified=True)
        log(db, "copy_verified", snapshot_id, result)
        output(result)


def retain(db, baseline, keep, apply):
    validate_ledger(db)
    records = db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.event_type == "recovery_snapshot").order_by(EvidenceRecord.sequence.desc()))
    ids = [r.subject_id for r in records if r.payload["baseline_id"] == baseline
           and not fetch(db, "expired", r.subject_id, False)]
    victims = ids[keep:]
    if apply and victims:
        approved(db, baseline)
        for identifier in ids[:keep]:
            drill_set(db, identifier)
        root = vault.storage()
        for identifier in victims:
            group = get_set(db, identifier)
            for blob in group["files"].values():
                unseal(blob)
            log(db, "expired", identifier, {"baseline_id": baseline})
            for blob in group["files"].values():
                folder = root / blob["id"]
                if (folder.parent != root or folder.resolve() != folder
                        or not re.fullmatch("[a-f0-9]{32}", folder.name)):
                    raise ValueError("Invalid snapshot storage path")
                for name in ("content.bin", "manifest.json"):
                    (folder / name).unlink()
                folder.rmdir()
    return dict(keep=keep, expired=victims if apply else [], would_expire=[] if apply else victims)


@app.command("retention")
def retention(baseline_id: str, keep: int = typer.Option(7, min=1),
              apply: bool = typer.Option(False, "--apply")):
    """Preview expiry of old sets. Explicit --apply removes only their stored blobs."""
    with session() as db:
        output(retain(db, baseline_id, keep, apply))


@app.command("schedule")
def schedule(baseline_id: str, interval: int = typer.Option(86400, min=60),
             keep: int | None = typer.Option(None, min=1), once: bool = False):
    """Back up and drill now, then repeat. --keep explicitly enables automatic expiry."""
    while True:
        with session() as db:
            result = create_set(db, baseline_id)
            output(result)
            output(drill_set(db, result["snapshot_id"]))
            if keep is not None:
                output(retain(db, baseline_id, keep, True))
        if once:
            return
        time.sleep(interval)


def parent_paths(root, group):
    missing = []
    for rel in sorted(group["directories"], key=lambda p: len(Path(p).parts)):
        path = safe_join(root, rel)
        if not path.exists():
            if rel == ".":
                raise ValueError("Restore a missing root with restore-copy")
            missing.append(rel)
        elif not path.is_dir():
            raise ValueError("Expected directory is occupied")
    return missing


def current_files(root, files):
    result = {}
    for rel in files:
        path = safe_join(root, rel)
        meta, _ = read(path)
        if meta and os.name == "posix" and os.listxattr(path):
            raise ValueError("Extended attributes require manual recovery")
        result[rel] = meta
    return result


def metadata(blob):
    return {k: v for k, v in blob.items() if k not in {"purpose", "id"}}


def save_plan(db, group, before, directories, service, source, kind):
    changed = [rel for rel, blob in group["files"].items() if before[rel] != metadata(blob)]
    if not changed:
        output({"status": "unchanged"})
        return
    identifier = uuid4().hex
    preview = dict(plan_id=identifier, baseline_id=group["baseline_id"], service=service,
                   service_state=service_state(service) if service else None,
                   paths=changed, directories=directories, source=source, kind=kind)
    log(db, "batch_plan", identifier, dict(preview, before=before))
    output(preview)


@app.command("plan-tree")
def plan_tree(snapshot_id: str, service: str | None = None):
    """Preview restoring tracked files. Additional files are never removed."""
    with session() as db:
        group = get_set(db, snapshot_id)
        root = Path(approved(db, group["baseline_id"])["root"])
        for blob in group["files"].values():
            unseal(blob)
        missing = parent_paths(root, group)
        save_plan(db, group, current_files(root, group["files"]), missing, service, snapshot_id, "tree")


@app.command("plan-config")
def plan_config(baseline_id: str, relative: str, setting: str, service: str | None = None):
    """Preview one allowlisted configuration change to an approved file."""
    if setting not in FIXES:
        raise typer.BadParameter("Choose " + ", ".join(FIXES))
    key, value = FIXES[setting]
    with session() as db:
        inventory = approved(db, baseline_id)
        root = Path(inventory["root"])
        path = safe_join(root, relative)
        if relative not in inventory["entries"] or inventory["entries"][relative]["type"] != "file":
            raise ValueError("Choose an approved configuration file")
        before = current_files(root, [relative])
        meta, contents = read(path)
        if meta != inventory["entries"][relative] or before[relative] != meta:
            raise ValueError("Configuration drift; review and approve a fresh baseline first")
        text = contents.decode("utf8")
        flags = re.M | (re.I if setting.startswith("php.") else 0)
        prefix = r"^([ \t]*" + re.escape(key) + r"[ \t]*=[ \t]*)"
        if len(re.findall(prefix, text, flags)) != 1:
            raise ValueError("Expected exactly one explicit assignment")
        pattern = prefix + r"(?:on|off|true|false|1|0)([ \t]*(?:[;#][^\r\n]*)?\r?)$"
        revised, count = re.subn(pattern, lambda m: m[1] + value + m[2], text, flags=flags)
        if count != 1:
            raise ValueError("Unsupported or ambiguous configuration syntax")
        raw = revised.encode("utf8")
        if raw == contents:
            output({"status": "unchanged"})
            return
        blob = seal(dict(meta, sha256=digest(raw)), raw)
        group = dict(baseline_id=baseline_id, files={relative: blob}, directories={})
        log(db, "candidate", blob["id"], group)
        save_plan(db, group, before, [], service, blob["id"], setting)


def write_group(root, paths, before, blobs, completed):
    for rel in paths:
        blob = blobs[rel]
        after = metadata(blob) if blob else None
        replace(safe_join(root, rel), before[rel], after, unseal(blob))
        completed.append(rel)


def execute_group(db, identifier, undo, yes):
    validate_ledger(db)
    plan = fetch(db, "batch_plan", identifier)
    root = Path(approved(db, plan["baseline_id"])["root"])
    tree = plan["kind"] == "tree"
    group = fetch(db, "snapshot" if tree else "candidate", plan["source"])
    action = "batch_rollback" if undo else "batch_apply"
    if fetch(db, action + "_requested", identifier, False):
        raise ValueError("Already attempted. Review signed history before planning again")
    paths = plan["paths"]
    directories = plan["directories"]
    if undo:
        fetch(db, "batch_apply_verified", identifier)
        blobs = fetch(db, "batch_apply_requested", identifier)["safety"]
        before = {rel: metadata(group["files"][rel]) for rel in paths}
    else:
        if tree:
            get_set(db, plan["source"])
        blobs = group["files"]
        before = plan["before"]
        if parent_paths(root, group) != directories:
            raise ValueError("Directory layout changed. Replan")
    for blob in blobs.values():
        unseal(blob)
    if not yes:
        typer.confirm(f"{action} {len(paths)} files under {str(root)!r}?", abort=True)
    if current_files(root, before) != before:
        raise ValueError("Stale recovery plan; no changes made")
    service = plan["service"]
    if service and not undo and service_state(service) != "active":
        raise ValueError("Service is not confirmed active. No changes made")
    safety = {}
    for rel in paths:
        meta, raw = read(safe_join(root, rel))
        if meta != before[rel]:
            raise ValueError("File changed before backup")
        safety[rel] = seal(meta, raw)
    log(db, action + "_requested", identifier, dict(safety=safety))
    completed, created = [], []
    state = None
    try:
        if not undo:
            for rel in directories:
                safe_join(root, rel).mkdir(mode=0o700)
                created.append(rel)
        write_group(root, paths, before, blobs, completed)
        expected = {rel: metadata(blob) if blob else None for rel, blob in blobs.items()}
        if current_files(root, expected) != expected:
            raise ValueError("Post-write verification failed")
        if service:
            state = service_state(service)
            if not undo and state != "active":
                raise ValueError("Service activation check failed")
    except Exception:
        unresolved = []
        for rel in reversed(completed):
            try:
                blob = blobs[rel]
                previous = safety[rel]
                replace(safe_join(root, rel), metadata(blob) if blob else None,
                        metadata(previous) if previous else None, unseal(previous))
            except Exception:
                unresolved.append(rel)
        for rel in reversed(created):
            try:
                safe_join(root, rel).rmdir()
            except (OSError, ValueError):
                unresolved.append(rel)
        log(db, action + "_failed", identifier, dict(verified=False, review=unresolved))
        raise
    retained = []
    if undo:
        for rel in reversed(directories):
            try:
                safe_join(root, rel).rmdir()
            except (OSError, ValueError):
                retained.append(rel)
    result = dict(plan_id=identifier, verified=True, files=len(paths), service_state=state,
                  retained_directories=retained)
    log(db, action + "_verified", identifier, result)
    output(result)


@app.command("apply-group")
def apply_group(plan_id: str, yes: bool = typer.Option(False, "--yes")):
    """Apply a reviewed tree or configuration change plan."""
    with session() as db:
        execute_group(db, plan_id, False, yes)


@app.command("rollback-group")
def rollback_group(plan_id: str, yes: bool = typer.Option(False, "--yes")):
    """Restore the verified pre-change file state of a completed plan."""
    with session() as db:
        execute_group(db, plan_id, True, yes)
