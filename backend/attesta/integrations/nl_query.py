import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from attesta.models import Asset, CompromiseSweep, Verdict


def answer_natural_language_query(db: Session, question: str, client_tag: str | None = None) -> dict[str, Any]:
    """Deterministically answer natural-language security posture queries over verified facts."""
    q = question.lower().strip()
    assets = {a.id: a for a in db.execute(select(Asset)).scalars().all()}
    verdicts = db.execute(select(Verdict).order_by(Verdict.created_at.desc())).scalars().all()

    # Deduplicate to latest verdict per (asset, rule)
    seen: set[tuple[str, str]] = set()
    latest: list[Verdict] = []
    for v in verdicts:
        asset = assets.get(v.asset_id)
        if not asset:
            continue
        if client_tag and asset.client_tag != client_tag:
            continue
        key = (v.asset_id, v.rule_id)
        if key not in seen:
            seen.add(key)
            latest.append(v)

    # Filter by state keywords
    target_states: set[str] | None = None
    if any(w in q for w in ("expose", "exposed", "vulnerable", "affected", "open")):
        target_states = {"exposed"}
    elif any(w in q for w in ("unknown", "unverified", "timeout", "failed")):
        target_states = {"unknown"}
    elif any(w in q for w in ("patched", "closed", "fixed", "mitigated", "safe")):
        target_states = {"patched", "backport_patched", "mitigated_by_config"}
    elif "drift" in q:
        matched = [
            {
                "asset": assets[v.asset_id].name,
                "rule_id": v.rule_id,
                "state": v.state,
                "reasons": v.reasons,
            }
            for v in latest
            if v.drift_reopened
        ]
        return {"question": question, "count": len(matched), "matches": matched}

    if any(w in q for w in ("sweep", "compromise", "backdoor", "suspicious", "ioc")):
        sweeps = db.execute(select(CompromiseSweep).order_by(CompromiseSweep.created_at.desc()).limit(50)).scalars().all()
        matched = [
            {
                "asset": assets[s.asset_id].name if s.asset_id in assets else s.asset_id,
                "rule_id": s.rule_id,
                "status": s.status,
                "findings": s.findings,
            }
            for s in sweeps
            if ("suspicious" not in q and "ioc" not in q) or s.status == "suspicious"
        ]
        return {"question": question, "count": len(matched), "matches": matched}

    # Optional package/rule keyword filter (e.g., "nginx", "livewire", "openssl")
    pkg_tokens = [tok for tok in re.findall(r"[a-z0-9_-]+", q) if tok in {"nginx", "livewire", "openssl", "laravel", "ubuntu"}]

    matched = []
    for v in latest:
        if target_states and v.state not in target_states:
            continue
        if pkg_tokens and not any(tok in v.rule_id.lower() for tok in pkg_tokens):
            continue
        matched.append(
            {
                "asset": assets[v.asset_id].name,
                "client_tag": assets[v.asset_id].client_tag,
                "rule_id": v.rule_id,
                "state": v.state,
                "reasons": v.reasons,
            }
        )

    return {"question": question, "count": len(matched), "matches": matched}
