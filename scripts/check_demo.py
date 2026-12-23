"""Exercise the isolated Compose demo in CI. Never seed a populated installation."""
import time
from pathlib import Path

import httpx


def main():
    auth = ("admin", Path("/data/admin.key").read_text().strip())
    with httpx.Client(base_url="http://frontend/api", auth=auth, timeout=20) as client:
        def get(path):
            return client.get(path).raise_for_status().json()

        assert httpx.get("http://frontend/ready").is_success
        assert get("/session") == {"role": "admin"}
        if get("/scans/history") or get("/assets") or get("/evidence/verify")["total_records"]:
            raise RuntimeError("Demo requires an empty disposable deployment")
        client.post("/demo/seed").raise_for_status()
        assert client.post("/demo/seed").status_code == 409
        assert get("/reports/findings?state=exposed")["total"] == 2
        assert len(get("/findings")) == 5
        source = get("/scans/history")[0]["id"]
        result = client.post("/jobs", json={"run_id": source}).raise_for_status().json()
        for _ in range(60):
            job = get("/scans/history?run_id=" + result["id"])[0]
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.5)
        assert job["status"] == "completed", job["status"]
        assert job["summary"]["counts"]["unknown"] == 1
        assert len(get("/findings")) == 5
        ledger = get("/evidence/verify")
        assert ledger["total_records"] == 6 and ledger["valid"]
        print("Verified five observations and one signed offline recheck")
        from concurrent.futures import ThreadPoolExecutor
        started = time.monotonic()
        def verify_read(_):
            snapshot = get("/overview")
            assert snapshot["assets"] == 5 and snapshot["ledger"]["valid"]
            assert snapshot["ledger"]["records"] == 6
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(verify_read, range(60)))
        print(f"Verified 60 concurrent-workload reads in {time.monotonic()-started:.2f}s")


if __name__ == "__main__":
    main()
