"""Offline reports shared by CLI and HTTP. Never include raw host snapshots."""
import csv
import io
import json
from datetime import datetime, timezone
from html import escape

from sqlalchemy import func, or_, select

from attesta.models import Advisory, Asset, Rule, ScanRun, Verdict

COLUMNS = ("asset", "rule_id", "state", "severity", "observed_at", "source", "run_id")
EXPORT_LIMIT = 10000


def report(db, *, search="", state="", severity="", history=False, limit=25, offset=0):
    rank = func.row_number().over(partition_by=(Verdict.asset_id, Verdict.rule_id),
                                   order_by=(Verdict.created_at.desc(), Verdict.id.desc()))
    data = (select(Asset.name.label("asset"), Verdict.rule_id, Verdict.state,
                   func.coalesce(Advisory.severity, "unknown").label("severity"),
                   Verdict.created_at.label("observed_at"), ScanRun.trigger.label("source"),
                   Verdict.scan_run_id.label("run_id"), rank.label("position"), Verdict.id)
            .select_from(Verdict).join(Asset, Asset.id == Verdict.asset_id)
            .join(ScanRun, ScanRun.id == Verdict.scan_run_id)
            .outerjoin(Rule, Rule.rule_id == Verdict.rule_id)
            .outerjoin(Advisory, Advisory.id == Rule.advisory_id).subquery())
    query = select(*(data.c[field] for field in COLUMNS))
    if not history:
        query = query.where(data.c.position == 1)
    if search.strip():
        term = search.strip().lower()
        query = query.where(or_(func.lower(data.c.asset).contains(term, autoescape=True),
                                func.lower(data.c.rule_id).contains(term, autoescape=True)))
    if state:
        query = query.where(data.c.state == state)
    if severity:
        query = query.where(func.lower(data.c.severity) == severity.lower())
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = []
    for row in db.execute(query.order_by(data.c.observed_at.desc(), data.c.id).limit(limit).offset(offset)).mappings():
        item = dict(row)
        stamp = item["observed_at"]
        item["observed_at"] = (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).isoformat()
        rows.append(item)
    return dict(total=total, offset=offset, rows=rows, generated_at=datetime.now(timezone.utc).isoformat(),
                filters=dict(search=search, state=state, severity=severity, history=history))


def cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\r","\n","\t")) else text


def render(data, fmt):
    if data["total"] != len(data["rows"]) or data["offset"]:
        raise ValueError("Too many results for one export. Narrow the filters.")
    if fmt == "json":
        return json.dumps(data, indent=2)
    if fmt == "csv":
        result = io.StringIO(newline="")
        writer = csv.writer(result)
        writer.writerow(COLUMNS)
        for row in data["rows"]:
            writer.writerow([cell(row[name]) for name in COLUMNS])
        return result.getvalue()
    if fmt != "html":
        raise ValueError("Choose json, csv or html")
    headers = "".join("<th>" + key.replace("_", " ").title() + "</th>" for key in COLUMNS)
    rows = "".join("<tr>" + "".join("<td>" + escape(str(r[k])) + "</td>" for k in COLUMNS) + "</tr>"
                   for r in data["rows"])
    scope = "All observations" if data["filters"]["history"] else "Latest per asset and rule"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>Attesta findings</title>
<style>body{{font:14px system-ui;color:#222;margin:4%}}table{{border-collapse:collapse;width:100%;font-size:12px}}
th,td{{padding:8px;text-align:left;border-bottom:1px solid #ccc;overflow-wrap:anywhere}}th{{background:#eee}}
@page{{size:landscape}}tr{{break-inside:avoid}}</style>
<h1>Attesta findings</h1><p>{scope} · {data['total']} results · {escape(data['generated_at'])}</p>
<p>Filters {escape(json.dumps(data['filters']))}</p><p>Unknown results require review. Demo results are synthetic.</p>
<table><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table></html>"""
