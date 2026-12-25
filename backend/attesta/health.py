"""Point-in-time checks for a local monitoring agent."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import sys
import os

from sqlalchemy import select

from attesta.evidence.ledger import verify_evidence_chain
from attesta.models import EvidenceRecord, HealthWatchState
from attesta.protection import EVENT
from attesta.recovery_sets import service_state
from attesta import alerts


def memory_available():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable"):
            values[key] = int(value.split()[0])
    return 100 * values["MemAvailable"] / values["MemTotal"]


def health(db, path, disk_limit, memory_floor, now=None, *, services=(), required=(),
           inode_limit=90, extra_paths=()):
    now = now or datetime.now(timezone.utc)
    checks = []

    def add(name, status, detail, action="", **metrics):
        item = dict(name=name, status=status, detail=detail, action=action, **metrics)
        item["severity"] = alerts.severity(item)
        checks.append(item)

    for index, target in enumerate(dict.fromkeys([path, *extra_paths])):
        suffix = f".{index+1}" if index else ""
        try:
            disk = shutil.disk_usage(target)
            used = 100 * (disk.total - disk.free) / disk.total
            high = used >= disk_limit
            add("disk"+suffix, "review" if high else "ok", f"{used:.1f}% used on {target}",
                "Check free space before the next scan or backup." if high else "", percent=round(used, 2))
        except (OSError, ZeroDivisionError):
            add("disk"+suffix, "unknown", f"Cannot measure {target}", "Check the path and permissions.")
            continue
        if hasattr(os, "statvfs"):
            try:
                fs = os.statvfs(target)
                if fs.f_files > 0:
                    used = 100 * (fs.f_files - fs.f_favail) / fs.f_files
                    high = used >= inode_limit
                    add("inodes"+suffix, "review" if high else "ok", f"{used:.1f}% used on {target}",
                        "Check directories with many small files." if high else "", percent=round(used, 2))
            except OSError:
                add("inodes"+suffix, "unknown", f"Cannot measure {target}", "Check filesystem access.")

    if sys.platform == "linux":
        try:
            free = memory_available()
            low = free < memory_floor
            add("memory", "review" if low else "ok", f"{free:.1f}% available",
                "Inspect memory use by service." if low else "", percent=round(free, 2))
        except (OSError, KeyError, ValueError, IndexError, ZeroDivisionError):
            add("memory", "unknown", "Cannot measure memory", "Check /proc/meminfo.")

    for service in sorted(set(services)):
        state = service_state(service)
        status = "ok" if state == "active" else "unknown" if state == "unknown" else "review"
        add("live."+service, status, state, "" if status == "ok" else f"Check systemctl status {service}.")

    chain = verify_evidence_chain(db)
    if not chain.valid:
        add("ledger", "unknown", "Verification failed", "Check the original signing key and database.")
    else:
        add("ledger", "ok", f"{chain.total_records} verified records")
        rows = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.event_type == EVENT, EvidenceRecord.sequence <= chain.total_records
        ).order_by(EvidenceRecord.sequence.desc()).execution_options(yield_per=32))
        worker = next((row.payload for row in rows if row.payload.get("recurring")), None)
        rows.close()
        if not worker:
            add("protection", "unknown", "No recurring check recorded", "Start attesta protect run PATH.")
        else:
            completed = datetime.fromisoformat(worker["completed"])
            age = (now - completed).total_seconds()
            if age < -120 or now >= completed + timedelta(seconds=worker["interval"] * 2 + 300):
                add("protection", "unknown", f"Last completion {completed.isoformat()}",
                    "Check the worker and system clock.")
            else:
                add("protection", "ok", f"Last completion {completed.isoformat()}")
            coverage = worker["checks"]
            for name in sorted(set(coverage) | set(required) | {"malware"}):
                state = coverage.get(name, "missing")
                status = "ok" if state == "ok" else "review" if state in {"review", "changed"} else "unknown"
                action = {
                    "malware": "Inspect flagged files in scan history before deciding on quarantine.",
                    "integrity": "Compare changes with the approved baseline and last deployment.",
                    "backup": "Check the latest recovery drill before relying on this backup.",
                    "hardening": "Review failed and unknown checks in the hardening assessment.",
                }.get(name, "Check the service and its latest logs.")
                if state == "missing":
                    action = "Include this check in the recurring protection command."
                add(name, status, state, "" if status == "ok" else action)
    states = {check["status"] for check in checks}
    return dict(status="unknown" if "unknown" in states else "review" if "review" in states else "ok",
                checked_at=now.isoformat(), checks=checks)


def transitions(previous, result, confirm=2):
    """Coalesce noisy checks. Missing observations never imply recovery."""
    changes = []
    seen = set()
    stale = any(c["name"] == "protection" and c["status"] != "ok" for c in result["checks"])
    for check in result["checks"]:
        name, status = check["name"], check["status"]
        noisy = name.split(".")[0] in {"disk", "inodes", "memory", "live"}
        if stale and not noisy and name not in {"ledger", "protection"} and status == "ok":
            continue
        seen.add(name)
        state = previous.setdefault(name, {"announced": "ok"})
        before = state["announced"]
        if status == before:
            state.pop("pending", None)
            state.pop("count", None)
            continue
        if state.get("pending") != status:
            state.update(pending=status, count=0)
        state["count"] += 1
        if noisy and state["count"] < confirm:
            continue
        changes.append(dict(**check, event="recovered" if status == "ok" else "alert", before=before))
        previous[name] = {"announced": status}
    for name in previous.keys() - seen:
        previous[name].pop("pending", None)
        previous[name].pop("count", None)
    return changes


def watch_events(db, profile, report, confirm, interval=300):
    from copy import deepcopy
    row = db.get(HealthWatchState, profile)
    previous = deepcopy(row.observations) if row else {}
    for item in report["checks"]:
        item["severity"] = alerts.severity(item)
    transitions(previous, report, confirm)
    changes, daily = alerts.record(db, profile, report, previous, interval, alerts.epoch())
    if daily:
        report["digest"] = daily
    if row is None:
        db.add(HealthWatchState(profile=profile, observations=previous))
    elif row.observations != previous:
        row.observations = previous
    db.commit()
    return changes
