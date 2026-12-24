"""Bounded benchmark for an isolated, seeded Compose test stack."""
import argparse
import time
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--populate-disposable-demo", action="store_true")
    parser.add_argument("--burst", action="store_true", help="Synchronize 100 dashboard API clients")
    args = parser.parse_args()
    auth = ("admin", Path("/data/admin.key").read_text().strip())
    paths = ("/api/overview", "/api/evidence/verify", "/api/session",
             "/api/scans/history", "/api/reports/findings", "/ready", "/api/fleet")
    with httpx.Client(base_url="http://frontend", auth=auth, timeout=15, trust_env=False) as client:
        baseline = client.get(paths[0]).raise_for_status().json()
        if baseline["ledger"]["records"] != 6 or not baseline["ledger"]["valid"]:
            raise RuntimeError("Run only after check_demo on a disposable deployment")
        if args.populate_disposable_demo:
            from attesta.db import SessionLocal
            from attesta.models import Asset
            with SessionLocal() as db:
                if baseline["assets"] != 5 or db.query(Asset).count() != 5:
                    raise RuntimeError("Expected the five-asset demo")
                db.add_all(Asset(name=f"synthetic-{i}", monitoring_paused=True) for i in range(9995))
                db.commit()
            baseline = client.get(paths[0]).raise_for_status().json()
            if baseline["assets"] != 10000:
                raise RuntimeError("Unexpected demo size")
        print("Assets", baseline["assets"], flush=True)

        def read(i):
            if barrier:
                barrier.wait(timeout=30)
            start = time.monotonic()
            try:
                response = client.get(paths[i % len(paths)])
                status = str(response.status_code)
                if status == "200":
                    doc = response.json()
                    if i % len(paths) == 0 and doc != baseline:
                        status = "inconsistent overview"
                    if i % len(paths) == 1 and not doc["valid"]:
                        status = "invalid ledger"
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                status = type(exc).__name__
            return status, time.monotonic() - start

        barrier = threading.Barrier(100) if args.burst else None
        for workers, count in ([(100, 300)] if args.burst else [(8, 1000), (24, 3000), (48, 6000)]):
            start = time.monotonic()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(read, range(count)))
            elapsed = time.monotonic() - start
            times = sorted(t for _, t in results)
            codes = Counter(s for s, _ in results)
            print(workers, "workers", codes, f"{count/elapsed:.1f} req/s",
                  f"p95={times[count*95//100-1]:.3f}s p99={times[count*99//100-1]:.3f}s",
                  flush=True)
            if codes["200"] != count:
                raise SystemExit("Load check failed")


if __name__ == "__main__":
    main()
