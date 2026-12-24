"""Exercise Attesta in a temporary SQLite installation. No live assets or network."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time


def exercise(args):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sqlalchemy import insert, select, func
    from sqlalchemy.exc import OperationalError
    from attesta.evidence.ledger import append_evidence
    from attesta import db, fleet
    from attesta.models import Asset

    start = time.monotonic()
    db.init_db()
    keys = [Ed25519PrivateKey.generate() for _ in range(args.nodes)]
    entries = [fleet.Enrollment(name=f"synthetic-{i}", group="test", environment="lab",
               public=k.public_key().public_bytes_raw().hex()) for i, k in enumerate(keys)]
    with db.SessionLocal() as session:
        for i in range(0, args.assets, 1000):
            session.execute(insert(Asset), [dict(name=f"paused-{n}", monitoring_paused=True)
                            for n in range(i, min(i+1000, args.assets))])
        session.commit()
        fleet.enroll_many(session, entries)
    db.engine.dispose()

    # Simulate a process disappearing after flush but before commit.
    child = subprocess.run([sys.executable, "-c", """
import os
from attesta.db import SessionLocal
from attesta.evidence.ledger import append_evidence
s = SessionLocal()
append_evidence(s, event_type="interrupted", subject_id="test", payload={})
os._exit(73)
"""], timeout=60)
    if child.returncode != 73:
        raise RuntimeError("Crash injection failed")

    # Limit only this connection. The real disk is never deliberately filled.
    with db.SessionLocal() as session:
        sql = session.connection().exec_driver_sql
        pages = sql("PRAGMA page_count").scalar_one()
        sql(f"PRAGMA max_page_count={pages}").scalar_one()
        try:
            append_evidence(session, event_type="pressure", subject_id="test",
                            payload={"data": "x" * 1048576})
        except OperationalError as exc:
            if exc.orig.sqlite_errorcode != sqlite3.SQLITE_FULL:
                raise
        else:
            raise RuntimeError("Expected SQLITE_FULL")
        session.rollback()
    db.engine.dispose()
    with db.SessionLocal() as session:
        if session.connection().exec_driver_sql("PRAGMA integrity_check").scalar_one() != "ok":
            raise RuntimeError("SQLite integrity failure")

    db.init_db()
    with db.SessionLocal() as session:
        if fleet.head(session) != args.nodes or session.scalar(
                select(func.count()).select_from(Asset).where(Asset.monitoring_paused)) != args.assets:
            raise RuntimeError("Recovery mismatch")
    cycle = 0
    deadline = time.monotonic() + args.seconds
    while True:
        cycle += 1
        tick = time.monotonic()
        batch = []
        for entry, key in zip(entries, keys):
            report = fleet.Report(name=entry.name, sequence=cycle, completed=int(time.time()),
                                  recurring=True, checks={"malware": "ok"}, metrics={"scanned": 1})
            batch.append(fleet.Envelope(report=report, signature=key.sign(report.message()).hex())
                         .model_dump_json().encode())
        with db.SessionLocal() as session:
            fleet.accept_many(session, batch)
        with db.SessionLocal() as session:
            rows = fleet.dashboard(session)["servers"]
            if len(rows) != args.nodes or any(
                row["status"] != "current" or len(row["history"]) != min(12, cycle)
                or row["history"][-1]["sequence"] != cycle for row in rows
            ):
                raise RuntimeError("Fleet state mismatch")
        elapsed = time.monotonic() - tick
        print(json.dumps(dict(assets=args.assets, nodes=args.nodes, cycles=cycle,
                              cycle_seconds=round(elapsed, 3), elapsed=round(time.monotonic()-start, 3),
                              db_bytes=Path("lab.db").stat().st_size)), flush=True)
        if elapsed > args.max_cycle_seconds:
            raise RuntimeError("Cycle time budget exceeded")
        if cycle >= args.cycles and time.monotonic() >= deadline:
            break
        if args.seconds:
            time.sleep(min(60, max(0, deadline-time.monotonic())))
    with db.SessionLocal() as session:
        if fleet.head(session) != (cycle+1)*args.nodes:
            raise RuntimeError("Record count mismatch")
    db.engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=int, default=1000)
    parser.add_argument("--nodes", type=int, default=10)
    parser.add_argument("--cycles", type=int, default=13)
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--max-cycle-seconds", type=int, default=120)
    options = parser.parse_args()
    if not (1 <= options.assets <= 100000 and 1 <= options.nodes <= 500
            and 1 <= options.cycles <= 10000 and 0 <= options.seconds <= 259200
            and options.max_cycle_seconds > 0):
        parser.error("Parameters outside supported test limits")
    original = Path.cwd()
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        try:
            for name in list(os.environ):
                if name.startswith("ATTESTA_"):
                    del os.environ[name]
            os.environ["ATTESTA_DATABASE_URL"] = "sqlite:///lab.db"
            exercise(options)
        finally:
            os.chdir(original)
