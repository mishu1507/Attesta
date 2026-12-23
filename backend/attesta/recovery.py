"""Single-file recovery from an explicitly backed-up, approved local baseline."""
import json
import os
import secrets
import stat
from pathlib import Path
from uuid import uuid4

import typer
from sqlalchemy import select

from attesta.integrity import approved
from attesta.malware import vault
from attesta.malware.commands import output, session, validate_ledger
from attesta.malware.scanner import check_path, digest, snapshot
from attesta.evidence.ledger import append_evidence
from attesta.models import EvidenceRecord

app = typer.Typer(help="Local verified file backups, recovery previews and rollback.")


def log(db, action, identifier, payload):
    append_evidence(db, event_type="recovery_" + action, subject_id=identifier, payload=payload)
    db.commit()


def fetch(db, action, identifier, required=True):
    event = db.scalar(select(EvidenceRecord).where(
        EvidenceRecord.event_type == "recovery_" + action, EvidenceRecord.subject_id == identifier))
    if required and not event:
        raise ValueError(f"No signed {action} record for this ID")
    return event.payload if event else None


def target_for(db, baseline, relative):
    inventory = approved(db, baseline)
    expected = inventory["entries"].get(relative)
    root = Path(inventory["root"])
    path = check_path(root / relative)
    if not expected or expected["type"] != "file" or not path.is_relative_to(root):
        raise ValueError("Choose a regular file listed in the approved baseline")
    if not path.parent.is_dir():
        raise ValueError("Restore the trusted parent directory first")
    return path, expected


def read(path):
    check_path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7000:
        raise ValueError("Recovery requires an ordinary, single-link file without special mode bits")
    data = snapshot(path)
    after = path.lstat()
    if not os.path.samestat(info, after) or info.st_ctime_ns != after.st_ctime_ns:
        raise ValueError("File changed during verification")
    meta = dict(type="file", mode=format(stat.S_IMODE(info.st_mode), "04o"), sha256=digest(data))
    if os.name == "posix":
        meta.update(uid=info.st_uid, gid=info.st_gid)
    return meta, data


def seal(meta, data):
    if meta is None:
        return None
    root = vault.storage()
    item = uuid4().hex
    folder = root / item
    folder.mkdir(mode=0o700)
    info = dict(id=item, purpose="recovery", **meta)
    raw = json.dumps(info, sort_keys=True).encode()
    nonce = secrets.token_bytes(12)
    blob = nonce + vault.cipher(root).encrypt(nonce, data, raw)
    vault.private_write(folder / "manifest.json", raw)
    vault.private_write(folder / "content.bin", blob)
    unseal(info)
    return info


def unseal(info):
    if info is None:
        return None
    root = vault.storage()
    folder = root / info["id"]
    if folder.resolve() != folder or folder.parent != root:
        raise ValueError("Invalid backup storage path")
    actual, data = vault.unpack(folder)
    if actual != info or actual["purpose"] != "recovery":
        raise ValueError("Backup metadata differs from the signed record")
    return data


def replace(path, before, after, data):
    """Stop writers before use. Stage locally and verify both sides of the operation."""
    temp = path.with_name(".attesta-" + secrets.token_hex(16))
    staged = False
    try:
        if after is not None:
            vault.private_write(temp, data)
            staged = True
            if os.name == "posix":
                os.chown(temp, after["uid"], after["gid"])
            os.chmod(temp, int(after["mode"], 8))
            if read(temp)[0] != after:
                raise ValueError("Staged content or permissions differ from plan")
        if read(path)[0] != before:
            raise ValueError("Target changed. Generate a fresh plan")
        if before is None:
            if os.name == "nt":
                # Windows rename refuses an occupied destination.
                temp.rename(path)
            else:
                os.link(temp, path)
                temp.unlink()
            staged = False
        elif after is None:
            # Undo creation only when the verified recovered file still matches.
            path.rename(temp)
            if read(temp)[0] != before:
                raise ValueError(f"Unexpected file preserved at {temp}")
            temp.unlink()
        else:
            os.replace(temp, path)
            staged = False
        if read(path)[0] != after:
            raise ValueError("Verification failed. Inspect the signed recovery history and backups")
    finally:
        if staged:
            temp.unlink(missing_ok=True)


@app.command("backup")
def backup(baseline_id: str, relative: str):
    """Save a verified, baseline-matching file before an incident."""
    with session() as db:
        path, expected = target_for(db, baseline_id, relative)
        meta, data = read(path)
        if meta != expected:
            raise ValueError("File does not match the approved baseline")
        blob = seal(meta, data)
        record = dict(baseline_id=baseline_id, relative=relative, blob=blob)
        log(db, "backup", blob["id"], record)
        output(dict(backup_id=blob["id"], sha256=meta["sha256"], verified=True))


@app.command("verify")
def verify(backup_id: str):
    """Decrypt a backup and verify its integrity without restoring it."""
    with session() as db:
        validate_ledger(db)
        backup = fetch(db, "backup", backup_id)
        unseal(backup["blob"])
        output(dict(backup_id=backup_id, verified=True))


@app.command("plan")
def plan(backup_id: str):
    """Preview changes. Writes only the signed proposal to the ledger."""
    with session() as db:
        validate_ledger(db)
        record = fetch(db, "backup", backup_id)
        path, expected = target_for(db, record["baseline_id"], record["relative"])
        if digest(unseal(record["blob"])) != expected["sha256"]:
            raise ValueError("Backup does not match this baseline")
        current, _ = read(path)
        if current == expected:
            output({"status": "unchanged"})
            return
        identifier = uuid4().hex
        plan = dict(plan_id=identifier, backup_id=backup_id, path=str(path),
                    action="replace" if current else "restore_missing", before=current, after=expected)
        log(db, "plan", identifier, plan)
        output(plan)


def execute(identifier, undo, yes):
    with session() as db:
        validate_ledger(db)
        plan = fetch(db, "plan", identifier)
        backup = fetch(db, "backup", plan["backup_id"])
        path, expected = target_for(db, backup["baseline_id"], backup["relative"])
        if str(path) != plan["path"] or expected != plan["after"]:
            raise ValueError("Target or baseline differs from plan")
        action = "rollback" if undo else "apply"
        if fetch(db, action + "_verified", identifier, False):
            raise ValueError("Operation already verified")
        before, after = plan["before"], plan["after"]
        blob = backup["blob"]
        if undo:
            fetch(db, "apply_verified", identifier)
            blob = fetch(db, "apply_requested", identifier)["safety_copy"]
            before, after = after, before
        elif fetch(db, "apply_requested", identifier, False):
            raise ValueError("Plan already attempted. Inspect history and generate a new plan")
        data = unseal(blob)
        if not yes:
            operation = "remove the restored file" if after is None else "restore verified content"
            typer.confirm(f"{action}: {operation} at {str(path)!r}?", abort=True)
        actual, original = read(path)
        if actual != before:
            raise ValueError("Target changed since planning. No changes made")
        if os.name == "posix" and before and os.listxattr(path):
            raise ValueError("Extended attributes require manual recovery")
        safety = seal(actual, original)
        log(db, action + "_requested", identifier, dict(safety_copy=safety))
        try:
            replace(path, before, after, data)
        except (OSError, ValueError):
            log(db, action + "_failed", identifier, {"verified": False})
            raise
        result = dict(plan_id=identifier, operation=action, verified=True, result=after)
        log(db, action + "_verified", identifier, result)
        output(result)


@app.command("apply")
def apply(plan_id: str, yes: bool = typer.Option(False, "--yes")):
    """Confirm and verify a single signed recovery plan."""
    execute(plan_id, False, yes)


@app.command("rollback")
def rollback(plan_id: str, yes: bool = typer.Option(False, "--yes")):
    """Reverse a verified restore, refusing any intervening edits."""
    execute(plan_id, True, yes)


@app.command("history")
def history(limit: int = typer.Option(20, min=1, max=200)):
    with session() as db:
        validate_ledger(db)
        rows = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.event_type.startswith("recovery_")
        ).order_by(EvidenceRecord.sequence.desc()).limit(limit))
        output([dict(event=r.event_type, id=r.subject_id, time=r.created_at, payload=r.payload) for r in rows])
