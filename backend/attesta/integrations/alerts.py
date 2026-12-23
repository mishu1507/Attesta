from typing import Any

import httpx


def build_ticket_payload(
    *,
    provider: str,
    advisory_id: str,
    rule_id: str,
    exposed_assets: list[str],
    reasons: list[str],
) -> dict[str, Any]:
    """Build a structured Slack, GitHub Issue, or Jira ticket payload for exposed/drift findings."""
    title = f"[Attesta] {advisory_id}: {len(exposed_assets)} host(s) exposed ({rule_id})"
    body = (
        f"Advisory: {advisory_id}\n"
        f"Rule: {rule_id}\n"
        f"Exposed assets: {', '.join(exposed_assets) or 'none'}\n"
        f"Reasons: {'; '.join(reasons[:5])}"
    )

    if provider == "slack":
        return {"text": f"*{title}*\n```{body}```"}
    if provider == "github":
        return {"title": title, "body": body, "labels": ["security", "attesta"]}
    if provider == "jira":
        return {
            "fields": {
                "summary": title,
                "description": body,
                "issuetype": {"name": "Bug"},
                "labels": ["security", "attesta"],
            }
        }
    return {"title": title, "body": body}


async def send_slack_webhook(webhook_url: str, payload: dict[str, Any]) -> bool:
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(webhook_url, json=payload)
        return resp.status_code < 300
