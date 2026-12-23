from typing import Any

import httpx
from sqlalchemy.orm import Session

from attesta.feeds.sync import _record_feed_status, upsert_advisory


async def sync_debian_tracker(db: Session, package: str = "nginx", release: str = "bookworm", limit: int = 15) -> int:
    """Sync authoritative backport fixes from Debian Security Tracker JSON."""
    count = 0
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get("https://security-tracker.debian.org/tracker/data/json")
            resp.raise_for_status()
            pkg_data = resp.json().get(package, {})
            for cve_id, info in list(pkg_data.items())[:limit]:
                rel = info.get("releases", {}).get(release, {})
                fixed_ver = rel.get("fixed_version")
                desc = info.get("description", "")
                upsert_advisory(
                    db,
                    primary_id=cve_id,
                    aliases=[],
                    source="debian_tracker",
                    title=f"{package}: {cve_id} (Debian {release})",
                    description=desc + (f" Fixed in {fixed_ver}." if fixed_ver else ""),
                    severity=rel.get("urgency", "medium"),
                    affected_packages=[package],
                )
                count += 1
        _record_feed_status(db, f"debian:{release}:{package}", count, "ok")
    except Exception as exc:
        _record_feed_status(db, f"debian:{release}:{package}", count, "error", str(exc))
    db.commit()
    return count


async def sync_ubuntu_tracker(db: Session, package: str = "nginx", limit: int = 15) -> int:
    """Sync authoritative Ubuntu Security Notices (USN) JSON for backport fixes."""
    count = 0
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(
                "https://ubuntu.com/security/cves.json",
                params={"package": package, "limit": limit},
            )
            resp.raise_for_status()
            for item in resp.json().get("cves", [])[:limit]:
                cve_id = item.get("id")
                if not cve_id:
                    continue
                upsert_advisory(
                    db,
                    primary_id=cve_id,
                    aliases=[],
                    source="ubuntu_tracker",
                    title=f"{package}: {cve_id}",
                    description=item.get("description", ""),
                    severity=item.get("priority", "medium"),
                    affected_packages=[package],
                )
                count += 1
        _record_feed_status(db, f"ubuntu:{package}", count, "ok")
    except Exception as exc:
        _record_feed_status(db, f"ubuntu:{package}", count, "error", str(exc))
    db.commit()
    return count
