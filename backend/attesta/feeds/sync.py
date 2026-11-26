from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.config import settings
from attesta.models import Advisory, FeedSyncStatus


def _normalize_aliases(primary_id: str, aliases: list[str]) -> list[str]:
    seen = {primary_id}
    out: list[str] = []
    for a in aliases:
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    return out


def upsert_advisory(
    db: Session,
    *,
    primary_id: str,
    aliases: list[str],
    source: str,
    title: str,
    description: str = "",
    severity: str = "unknown",
    kev_listed: bool = False,
    epss_score: float | None = None,
    affected_packages: list[str] | None = None,
    references: list[str] | None = None,
) -> Advisory:
    """Merge an advisory into the alias graph (by primary_id or existing alias)."""
    stmt = select(Advisory).where(Advisory.primary_id == primary_id)
    existing = db.execute(stmt).scalar_one_or_none()

    if existing is None:
        all_rows = db.execute(select(Advisory)).scalars().all()
        lookup_ids = {primary_id, *aliases}
        for row in all_rows:
            if row.primary_id in lookup_ids or any(a in lookup_ids for a in (row.aliases or [])):
                existing = row
                break

    if existing is not None:
        merged_aliases = _normalize_aliases(existing.primary_id, [*(existing.aliases or []), primary_id, *aliases])
        existing.aliases = merged_aliases
        if title and not existing.title:
            existing.title = title
        if description and len(description) > len(existing.description or ""):
            existing.description = description
        if kev_listed:
            existing.kev_listed = True
        if epss_score is not None:
            existing.epss_score = epss_score
        if affected_packages:
            existing.affected_packages = sorted(set([*(existing.affected_packages or []), *affected_packages]))
        existing.synced_at = datetime.now(timezone.utc)
        return existing

    adv = Advisory(
        primary_id=primary_id,
        aliases=_normalize_aliases(primary_id, aliases),
        source=source,
        title=title,
        description=description,
        severity=severity,
        kev_listed=kev_listed,
        epss_score=epss_score,
        affected_packages=affected_packages or [],
        references=references or [],
    )
    db.add(adv)
    return adv


def _record_feed_status(
    db: Session, source: str, count: int, status: str, error: str | None = None
) -> None:
    row = db.get(FeedSyncStatus, source)
    now = datetime.now(timezone.utc)
    if row is None:
        row = FeedSyncStatus(source=source)
        db.add(row)
    row.last_synced_at = now
    row.records_synced = count
    row.status = status
    row.error = error


async def sync_osv_for_package(db: Session, package: str, ecosystem: str = "Packagist") -> int:
    """Query OSV.dev for a package and merge findings into the alias graph."""
    count = 0
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"name": package, "ecosystem": ecosystem}},
            )
            resp.raise_for_status()
            vulns = resp.json().get("vulns", [])
            for v in vulns[:25]:
                osv_id = v.get("id", "")
                aliases = v.get("aliases", [])
                cve = next((a for a in aliases if a.startswith("CVE-")), None)
                primary = cve or osv_id
                all_aliases = [osv_id, *aliases] if cve else aliases
                upsert_advisory(
                    db,
                    primary_id=primary,
                    aliases=all_aliases,
                    source="osv",
                    title=v.get("summary") or primary,
                    description=v.get("details", ""),
                    severity="high",
                    affected_packages=[package],
                    references=[r.get("url", "") for r in v.get("references", []) if r.get("url")],
                )
                count += 1
        _record_feed_status(db, f"osv:{ecosystem}:{package}", count, "ok")
    except Exception as exc:
        _record_feed_status(db, f"osv:{ecosystem}:{package}", count, "error", str(exc))
    db.commit()
    return count


async def sync_cisa_kev(db: Session, limit: int = 30) -> int:
    """Sync recent CISA Known Exploited Vulnerabilities and enrich matching advisories."""
    count = 0
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])[:limit]
            for item in vulns:
                cve_id = item.get("cveID")
                if not cve_id:
                    continue
                upsert_advisory(
                    db,
                    primary_id=cve_id,
                    aliases=[],
                    source="cisa_kev",
                    title=item.get("vulnerabilityName", cve_id),
                    description=item.get("shortDescription", ""),
                    severity="critical",
                    kev_listed=True,
                    affected_packages=[item.get("product", "")] if item.get("product") else [],
                )
                count += 1
        _record_feed_status(db, "cisa_kev", count, "ok")
    except Exception as exc:
        _record_feed_status(db, "cisa_kev", count, "error", str(exc))
    db.commit()
    return count


async def enrich_epss(db: Session, cve_ids: list[str]) -> int:
    """Fetch FIRST EPSS scores for a list of CVE IDs."""
    if not cve_ids:
        return 0
    updated = 0
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                "https://api.first.org/data/v1/epss",
                params={"cve": ",".join(cve_ids[:50])},
            )
            resp.raise_for_status()
            for row in resp.json().get("data", []):
                cve = row.get("cve")
                score = float(row["epss"]) if row.get("epss") is not None else None
                if cve and score is not None:
                    stmt = select(Advisory).where(Advisory.primary_id == cve)
                    adv = db.execute(stmt).scalar_one_or_none()
                    if adv:
                        adv.epss_score = score
                        updated += 1
        _record_feed_status(db, "first_epss", updated, "ok")
    except Exception as exc:
        _record_feed_status(db, "first_epss", updated, "error", str(exc))
    db.commit()
    return updated


async def sync_nvd_cve(db: Session, cve_id: str) -> dict[str, Any] | None:
    """Fetch a single CVE from NVD API 2.0 (uses ATTESTA_NVD_API_KEY if configured)."""
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    try:
        async with httpx.AsyncClient(timeout=15, headers=headers) as client:
            resp = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve_id},
            )
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            if not vulns:
                return None
            cve_data = vulns[0].get("cve", {})
            descs = cve_data.get("descriptions", [])
            en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            upsert_advisory(
                db,
                primary_id=cve_id,
                aliases=[],
                source="nvd",
                title=cve_id,
                description=en_desc,
                severity="high",
            )
            _record_feed_status(db, "nvd", 1, "ok")
            db.commit()
            return cve_data
    except Exception as exc:
        _record_feed_status(db, "nvd", 0, "error", str(exc))
        db.commit()
        return None
