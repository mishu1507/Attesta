"""Local notification policy. No changes to the signed evidence or scan schedule."""
from copy import deepcopy
from datetime import datetime, timezone

from attesta.models import HealthWatchState


def epoch():
    return int(datetime.now(timezone.utc).timestamp())


def read(db, key):
    row = db.get(HealthWatchState, key)
    return deepcopy(row.observations) if row else {}


def write(db, key, value):
    row = db.get(HealthWatchState, key)
    if row:
        row.observations = value
    else:
        db.add(HealthWatchState(profile=key, observations=value))


def windows(db, now):
    return {name: expiry for name, expiry in read(db, "silences").items() if expiry > now}


def silence(db, name, minutes):
    from attesta.recovery_sets import SERVICES
    now = epoch()
    active = windows(db, now)
    allowed = {"all", "disk", "inodes", "memory", "protection", "integrity", "hardening", "backup"}
    allowed.update(prefix + s for s in SERVICES for prefix in ("service.", "live."))
    if name not in allowed:
        raise ValueError("Choose one of " + ", ".join(sorted(allowed)))
    if minutes:
        active[name] = now + minutes * 60
    else:
        active.pop(name, None)
    write(db, "silences", active)
    db.commit()
    return active


def muted(name, active):
    return "all" in active or name in active or name.split(".")[0] in active


def severity(item):
    if item["status"] == "ok":
        return "ok"
    name = item["name"]
    if name == "ledger" or (name == "malware" and item["status"] == "review"):
        return "critical"
    if name.split(".")[0] in {"disk", "inodes"} and item.get("percent", 0) >= 98:
        return "critical"
    return "warning"


def record(db, profile, result, confirmed, interval, now):
    """Update bounded hourly statistics and return one delivery batch per poll."""
    data = read(db, "latest")
    if data.get("profile") != profile:
        data = dict(profile=profile, hours={}, sent={}, next_digest=now+86400)
    active = windows(db, now)
    hour = now // 3600
    data["hours"] = {k: v for k, v in data["hours"].items() if hour-23 <= int(k) <= hour}
    bucket = data["hours"].setdefault(str(hour), dict(opened={}, recovered=0, samples=0, values={}))
    bucket["samples"] += 1
    issues, changes = [], []
    for item in result["checks"]:
        name = item["name"]
        if "percent" in item:
            bucket["values"][name] = item["percent"]
        state = confirmed.get(name, {})
        if state.get("announced", "ok") != item["status"]:
            if state.get("announced", "ok") != "ok" and "issue" in state:
                issues.append(state["issue"])
            continue
        sent = data["sent"].setdefault(name, {})
        level = item["severity"]
        if level == "ok":
            if sent.get("open"):
                bucket["recovered"] += 1
                if sent.get("notified") and not muted(name, active):
                    changes.append(dict(item, event="recovered", before=sent["open"]))
                sent.update(open=None, notified=False)
            continue
        issues.append(item)
        state["issue"] = item
        if not sent.get("open"):
            counts = bucket["opened"]
            counts[name] = counts.get(name, 0) + 1
        sent["open"] = item["status"]
        if sent.get("notified") and (level != "critical" or sent["notified"] == "critical"):
            continue
        if level != "critical" and (muted(name, active) or now < sent.get("cooldown", 0)):
            continue
        changes.append(dict(item, event="alert", before="ok" if not sent.get("notified") else "warning"))
        sent.update(notified=level, cooldown=now+1800)
    data.update(issues=sorted(issues, key=lambda x: x["severity"] != "critical"),
                checked=now, interval=interval)
    due = now >= data["next_digest"] and "all" not in active
    if due:
        data["next_digest"] = now+86400
    write(db, "latest", data)
    return changes, summary(data, active, now) if due else None


def summary(data, active, now):
    hours = sorted((int(k), v) for k,v in data.get("hours", {}).items()
                   if now//3600-23 <= int(k) <= now//3600)
    counts, values = {}, {}
    for _, bucket in hours:
        for name, count in bucket["opened"].items():
            counts[name] = counts.get(name, 0) + count
        for name, value in bucket["values"].items():
            values.setdefault(name, []).append(value)
    return dict(checked=data.get("checked"), silences=active,
                stale=not data or now-data["checked"] > data["interval"]*2+60,
                issues=data.get("issues", []), samples=sum(v["samples"] for _,v in hours),
                recovered=sum(v["recovered"] for _,v in hours),
                recurring={k:v for k,v in counts.items() if v >= 2},
                trends=[dict(name=k, first=v[0], latest=v[-1], delta=round(v[-1]-v[0], 1))
                        for k,v in values.items() if len(v)>1])


def digest(db):
    now = epoch()
    return summary(read(db, "latest"), windows(db, now), now)
