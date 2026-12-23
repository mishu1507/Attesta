from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Template

from attesta.models import VerdictState

_STATE_TO_OPENVEX = {
    VerdictState.EXPOSED.value: ("affected", None),
    VerdictState.PATCHED.value: ("fixed", None),
    VerdictState.BACKPORT_PATCHED.value: ("fixed", None),
    VerdictState.MITIGATED_BY_CONFIG.value: ("not_affected", "inline_mitigations_already_exist"),
    VerdictState.NOT_APPLICABLE.value: ("not_affected", "component_not_present"),
    VerdictState.UNKNOWN.value: ("under_investigation", None),
}


def build_openvex_document(
    *,
    advisory_id: str,
    author: str,
    verdicts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate an OpenVEX v0.2.0 JSON document from verified host/repo verdicts."""
    now = datetime.now(timezone.utc).isoformat()
    statements = []
    for v in verdicts:
        effective_state = VerdictState.UNKNOWN.value if v.get("unreviewed_rule") else v["state"]
        status, justification = _STATE_TO_OPENVEX.get(effective_state, ("under_investigation", None))
        stmt: dict[str, Any] = {
            "vulnerability": {"name": advisory_id},
            "products": [{"@id": f"pkg:attesta/{v['asset_name']}"}],
            "status": status,
            "timestamp": v.get("created_at", now),
            "status_notes": "; ".join(v.get("reasons", [])),
        }
        if justification:
            stmt["justification"] = justification
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://attesta.local/vex/{advisory_id}/{now}",
        "author": author,
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }


def build_csaf_document(
    *,
    advisory_id: str,
    author: str,
    verdicts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate a CSAF 2.0 VEX document from verified host/repo verdicts."""
    now = datetime.now(timezone.utc).isoformat()
    product_tree = {
        "branches": [
            {
                "category": "vendor",
                "name": author,
                "branches": [
                    {
                        "category": "product_name",
                        "name": v["asset_name"],
                        "product": {"name": v["asset_name"], "product_id": f"attesta-{v['asset_name']}"},
                    }
                    for v in verdicts
                ],
            }
        ]
    }
    product_status: dict[str, list[str]] = {
        "known_affected": [],
        "fixed": [],
        "known_not_affected": [],
        "under_investigation": [],
    }
    for v in verdicts:
        pid = f"attesta-{v['asset_name']}"
        st = VerdictState.UNKNOWN.value if v.get("unreviewed_rule") else v["state"]
        if st == VerdictState.EXPOSED.value:
            product_status["known_affected"].append(pid)
        elif st in {VerdictState.PATCHED.value, VerdictState.BACKPORT_PATCHED.value}:
            product_status["fixed"].append(pid)
        elif st in {VerdictState.MITIGATED_BY_CONFIG.value, VerdictState.NOT_APPLICABLE.value}:
            product_status["known_not_affected"].append(pid)
        else:
            product_status["under_investigation"].append(pid)

    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": f"Attesta CSAF VEX for {advisory_id}",
            "publisher": {"category": "vendor", "name": author, "namespace": "https://attesta.local"},
            "tracking": {
                "id": f"ATTESTA-{advisory_id}",
                "status": "final",
                "version": "1",
                "initial_release_date": now,
                "current_release_date": now,
            },
        },
        "product_tree": product_tree,
        "vulnerabilities": [{"cve": advisory_id, "product_status": product_status}],
    }


_REPORT_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Attesta Evidence Pack — {{ advisory_id }}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 32px; color: #111827; }
  h1 { font-size: 22px; margin-bottom: 4px; }
  .meta { color: #4b5563; font-size: 13px; margin-bottom: 18px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0 22px; }
  .kpi { border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px; background: #f9fafb; }
  .kpi-label { font-size: 11px; text-transform: uppercase; color: #6b7280; }
  .kpi-val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
  .exposed { background: #fee2e2; color: #991b1b; }
  .patched, .backport_patched, .mitigated_by_config { background: #dcfce7; color: #166534; }
  .not_applicable { background: #e5e7eb; color: #374151; }
  .unknown { background: #fef3c7; color: #92400e; }
  table { width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }
  th, td { border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f9fafb; }
  .footer { margin-top: 24px; font-size: 12px; color: #6b7280; border-top: 1px solid #e5e7eb; padding-top: 12px; }
  code { background: #f3f4f6; padding: 2px 5px; border-radius: 4px; }
</style>
</head>
<body>
  <h1>Attesta Verification Evidence Pack: {{ advisory_id }}</h1>
  <div class="meta">
    Client: <strong>{{ client_tag }}</strong> |
    Generated: {{ generated_at }} |
    Ledger Integrity: <strong>{{ "VERIFIED" if chain_valid else "INVALID" }}</strong>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Total Assets</div><div class="kpi-val">{{ verdicts | length }}</div></div>
    <div class="kpi"><div class="kpi-label">Verified Closed</div><div class="kpi-val" style="color:#166534;">{{ closed_count }}</div></div>
    <div class="kpi"><div class="kpi-label">Exposed</div><div class="kpi-val" style="color:#991b1b;">{{ exposed_count }}</div></div>
    <div class="kpi"><div class="kpi-label">Unknown (Never Safe)</div><div class="kpi-val" style="color:#92400e;">{{ unknown_count }}</div></div>
  </div>
  <p><strong>Question:</strong> Were we affected by {{ advisory_id }}, and is it closed on every host?</p>
  <table>
    <thead>
      <tr>
        <th>Asset</th>
        <th>OS / Type</th>
        <th>Verdict</th>
        <th>Proof / Reasons</th>
      </tr>
    </thead>
    <tbody>
      {% for v in verdicts %}
      <tr>
        <td><strong>{{ v.asset_name }}</strong>{% if v.is_canary %} (Canary){% endif %}</td>
        <td>{{ v.os_id or v.asset_type }}</td>
        <td><span class="badge {{ v.state }}">{{ v.state }}</span></td>
        <td>{{ v.reasons | join("; ") }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  <div class="footer">
    Signed by Attesta Ed25519 Evidence Ledger. Verify chain anytime via <code>GET /api/evidence/verify</code>.
    Note: Technical verification evidence, not legal proof.
  </div>
</body>
</html>"""
)


def render_client_one_pager_html(
    *,
    advisory_id: str,
    client_tag: str,
    verdicts: list[dict[str, Any]],
    chain_valid: bool,
) -> str:
    closed_count = sum(
        1 for v in verdicts if v.get("state") in {"patched", "backport_patched", "mitigated_by_config"}
    )
    exposed_count = sum(1 for v in verdicts if v.get("state") == "exposed")
    unknown_count = sum(1 for v in verdicts if v.get("state") == "unknown")
    return _REPORT_TEMPLATE.render(
        advisory_id=advisory_id,
        client_tag=client_tag,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        verdicts=verdicts,
        chain_valid=chain_valid,
        closed_count=closed_count,
        exposed_count=exposed_count,
        unknown_count=unknown_count,
    )


def export_client_one_pager_pdf(html: str, output_path: Path) -> bool:
    """Render HTML to PDF if WeasyPrint is installed; otherwise write HTML fallback."""
    try:
        from weasyprint import HTML  # type: ignore

        HTML(string=html).write_pdf(str(output_path))
        return True
    except Exception:
        output_path.with_suffix(".html").write_text(html, encoding="utf-8")
        return False
