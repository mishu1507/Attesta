import asyncio
from datetime import datetime, timezone
from typing import Any

from attesta.config import settings
from attesta.db import SessionLocal
from attesta.drift.monitor import run_drift_check
from attesta.feeds.sync import sync_cisa_kev


SCHEDULER_STATE: dict[str, Any] = {
    "enabled": False,
    "last_drift_run_at": None,
    "last_feed_sync_at": None,
    "drift_runs_total": 0,
    "feed_syncs_total": 0,
}


async def background_scheduler_loop(stop_event: asyncio.Event) -> None:
    """Periodic background worker for scheduled drift re-verification and feed sync."""
    drift_interval = getattr(settings, "drift_interval_seconds", 0)
    feed_interval = getattr(settings, "feed_sync_interval_seconds", 0)
    if drift_interval <= 0 and feed_interval <= 0:
        return

    SCHEDULER_STATE["enabled"] = True
    last_drift = 0.0
    last_feed = 0.0
    loop = asyncio.get_running_loop()

    while not stop_event.is_set():
        now_mono = loop.time()
        try:
            if drift_interval > 0 and (now_mono - last_drift) >= drift_interval:
                with SessionLocal() as db:
                    await run_drift_check(db)
                last_drift = now_mono
                SCHEDULER_STATE["last_drift_run_at"] = datetime.now(timezone.utc).isoformat()
                SCHEDULER_STATE["drift_runs_total"] += 1

            if feed_interval > 0 and (now_mono - last_feed) >= feed_interval:
                with SessionLocal() as db:
                    await sync_cisa_kev(db, limit=20)
                last_feed = now_mono
                SCHEDULER_STATE["last_feed_sync_at"] = datetime.now(timezone.utc).isoformat()
                SCHEDULER_STATE["feed_syncs_total"] += 1
        except Exception:
            pass

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            continue
