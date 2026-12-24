"""Disposable, offline scale checks. Run with Attesta installed."""
import argparse
import base64
import os
from pathlib import Path
import tempfile
import time


def history(count):
    from sqlalchemy import insert
    from attesta import db
    from attesta.models import EvidenceRecord
    from attesta.evidence.ledger import (compute_record_hash, GENESIS_HASH,
                                         verify_evidence_chain, _load_or_create_signing_key)
    db.init_db()
    key = _load_or_create_signing_key()
    prev = GENESIS_HASH
    batch = []
    with db.SessionLocal() as session:
        for i in range(1, count+1):
            digest = compute_record_hash(i, "demo", "test", {}, {}, prev)
            batch.append(dict(sequence=i, event_type="demo", subject_id="test", payload={},
                              feed_snapshot={}, prev_hash=prev, record_hash=digest,
                              signature=base64.b64encode(key.sign(digest.encode())).decode()))
            prev = digest
            if len(batch) == 1000 or i == count:
                session.execute(insert(EvidenceRecord), batch)
                session.commit()
                batch.clear()
        print("Signed", count, flush=True)
        result = verify_evidence_chain(session)
        if not result.valid or result.total_records != count:
            raise RuntimeError("Ledger verification failed")
    db.engine.dispose()


def files(count):
    from attesta.integrity import capture, compare, MAX_ENTRIES
    root = Path.cwd() / "partition"
    root.mkdir()
    width = min(5000, MAX_ENTRIES-1)
    for offset in range(0, count, width):
        paths = [root / str(i) for i in range(offset, min(offset+width, count))]
        for path in paths:
            path.write_bytes(b"sample")
        first = capture(root)
        paths[0].write_bytes(b"changed")
        result = compare(first, capture(root))
        if (first["errors"] or result["status"] != "changed" or result["checked"] != len(paths)+1
                or result["counts"] != {"modified": 1} or result["changes"][0]["path"] != paths[0].name):
            raise RuntimeError("Partition comparison failed")
        for path in paths:
            path.unlink()
        if (offset+len(paths)) % 50000 == 0:
            print("Checked files", offset+len(paths), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=["history", "files"])
    parser.add_argument("--count", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.count <= 1000000:
        parser.error("Use 1 to 1000000 samples")
    start = time.monotonic()
    original = Path.cwd()
    with tempfile.TemporaryDirectory() as work:
        try:
            os.chdir(work)
            for name in list(os.environ):
                if name.startswith("ATTESTA_"):
                    del os.environ[name]
            os.environ["ATTESTA_DATABASE_URL"] = "sqlite:///scale.db"
            (history if args.profile == "history" else files)(args.count)
        finally:
            os.chdir(original)
    print("Verified", args.profile, args.count, round(time.monotonic()-start, 2), "seconds")
