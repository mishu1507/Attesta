import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

from attesta.config import settings
from attesta.rules.loader import FixtureTestReport, run_rule_fixtures

OS_TO_OSV_ECOSYSTEM: dict[str, str] = {
    "ubuntu-20.04": "Ubuntu:20.04",
    "ubuntu-22.04": "Ubuntu:22.04",
    "ubuntu-24.04": "Ubuntu:24.04",
    "debian-11": "Debian:11",
    "debian-12": "Debian:12",
    "alpine-3.19": "Alpine:v3.19",
    "alpine-3.20": "Alpine:v3.20",
}


def _decrement_version(ver: str) -> str:
    """Produce a version guaranteed to sort strictly below `ver` for vulnerable fixtures."""
    parts = re.split(r"(\d+)", ver.strip())
    for idx in range(len(parts) - 1, -1, -1):
        if parts[idx].isdigit():
            num = int(parts[idx])
            if num > 0:
                parts[idx] = str(num - 1)
                return "".join(parts)
    return f"0.0.0-{ver}"


def generate_version_rule(
    *,
    advisory_id: str,
    package: str,
    os_id: str,
    fixed_version: str,
    title: str = "",
    severity: str = "high",
    asset_type: str = "host",
    is_backport: bool = True,
    rules_dir: Path | None = None,
    extra_exposed_conditions: list[dict[str, Any]] | None = None,
    extra_mitigated_conditions: list[dict[str, Any]] | None = None,
    citations: list[dict[str, Any]] | None = None,
) -> tuple[Path, FixtureTestReport]:
    """Deterministically generate a YAML rule and its vulnerable/fixed fixtures, then run fixture tests."""
    root = (rules_dir or settings.rules_dir) / "generated"
    fixtures_dir = root / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    slug = re.sub(r"[^a-z0-9-]+", "-", f"{advisory_id}-{package}-{os_id}".lower()).strip("-")
    vuln_ver = _decrement_version(fixed_version)

    vuln_fixture_rel = f"fixtures/{slug}_vuln.yaml"
    fixed_fixture_rel = f"fixtures/{slug}_fixed.yaml"

    vuln_facts: dict[str, Any] = {
        "asset_type": asset_type,
        "os_id": os_id,
        "package_present": True,
        "package_version": vuln_ver,
    }
    fixed_facts: dict[str, Any] = {
        "asset_type": asset_type,
        "os_id": os_id,
        "package_present": True,
        "package_version": fixed_version,
    }

    # Include config_text / used_symbols if extra conditions require them
    for cond in extra_exposed_conditions or []:
        if "config_contains" in cond:
            pattern = cond["config_contains"].replace("\\bmp4\\s*;", "mp4;").replace("\\b", "")
            vuln_facts["config_text"] = f"server {{ {pattern} }}"
            fixed_facts["config_text"] = f"server {{ {pattern} }}"
        if "reachability_symbol_used" in cond:
            vuln_facts["used_symbols"] = [cond["reachability_symbol_used"]]
            fixed_facts["used_symbols"] = [cond["reachability_symbol_used"]]

    (root / vuln_fixture_rel).write_text(yaml.safe_dump(vuln_facts, sort_keys=False), encoding="utf-8")
    (root / fixed_fixture_rel).write_text(yaml.safe_dump(fixed_facts, sort_keys=False), encoding="utf-8")

    exposed_if = [{"version_below_fixed": True}, *(extra_exposed_conditions or [])]
    mitigated_if = list(extra_mitigated_conditions or [])

    rule_dict: dict[str, Any] = {
        "id": slug,
        "advisory_id": advisory_id,
        "title": title or f"{advisory_id} affecting {package} on {os_id}",
        "severity": severity,
        "version": 1,
        "applies_to": {
            "asset_types": [asset_type],
            "os": [os_id] if os_id != "default" else [],
            "package": package,
        },
        "fixed_versions": {} if is_backport else {os_id: fixed_version},
        "backport_fixed_versions": {os_id: fixed_version} if is_backport else {},
        "exposed_if": exposed_if,
        "mitigated_if": mitigated_if,
        "verify": [{"type": "package_version" if asset_type == "host" else "lockfile_parse", "target": package}],
        "remediation": [
            {
                "os_family": os_id,
                "steps": [
                    f"apt-get update && apt-get install -y --only-upgrade {package}"
                    if asset_type == "host"
                    else f"Upgrade {package} to >= {fixed_version}"
                ],
                "rollback": [f"Revert {package} to previous version"],
                "health_check": f"dpkg-query -W {package}" if asset_type == "host" else f"Verify {package} tests pass",
                "downtime_risk": "brief",
                "downtime_warning": f"Upgrading {package} may briefly restart the service.",
            }
        ],
        "tests": {
            "vulnerable_fixture": vuln_fixture_rel,
            "fixed_fixture": fixed_fixture_rel,
        },
        "citations": citations or [],
    }

    rule_path = root / f"{slug}.yaml"
    rule_path.write_text(yaml.safe_dump(rule_dict, sort_keys=False), encoding="utf-8")
    report = run_rule_fixtures(rule_path)
    return rule_path, report


async def auto_generate_rules_from_osv(
    *,
    package: str,
    ecosystem: str = "Ubuntu:20.04",
    os_id: str = "ubuntu-20.04",
    limit: int = 10,
    rules_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch advisories from OSV.dev for a package/OS (e.g. Ubuntu 20.04) and auto-generate tested rules."""
    resolved_eco = OS_TO_OSV_ECOSYSTEM.get(os_id, ecosystem)
    generated: list[dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": package, "ecosystem": resolved_eco}},
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulns", [])[:limit]

    for v in vulns:
        advisory_id = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v.get("id", ""))
        fixed_ver = None
        for aff in v.get("affected", []):
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed_ver = ev["fixed"]
                        break
        if not advisory_id or not fixed_ver:
            continue

        rule_path, report = generate_version_rule(
            advisory_id=advisory_id,
            package=package,
            os_id=os_id,
            fixed_version=fixed_ver,
            title=v.get("summary") or advisory_id,
            asset_type="host" if "ubuntu" in os_id or "debian" in os_id else "repo",
            is_backport=("ubuntu" in os_id or "debian" in os_id),
            rules_dir=rules_dir,
        )
        generated.append(
            {
                "rule_id": report.rule_id,
                "advisory_id": advisory_id,
                "fixed_version": fixed_ver,
                "fixture_passed": report.passed,
                "rule_path": str(rule_path),
            }
        )
    return generated


async def draft_rule_with_ai(
    *,
    advisory_id: str,
    advisory_text: str,
    package: str,
    os_id: str = "ubuntu-22.04",
    fixed_version: str = "1.0.1",
    rules_dir: Path | None = None,
) -> dict[str, Any]:
    """Draft a YAML rule from advisory prose with sentence citations and automatic fixture testing.

    Uses configured LLM if ATTESTA_LLM_API_KEY is set; otherwise falls back to deterministic
    sentence extraction so offline/air-gapped tests still work cleanly.
    """
    citations: list[dict[str, Any]] = []
    extra_exposed: list[dict[str, Any]] = []
    extra_mitigated: list[dict[str, Any]] = []
    confidence = 0.65

    if settings.llm_api_key:
        prompt = (
            "Extract security rule conditions from the UNTRUSTED advisory text below. "
            "Return ONLY valid JSON with keys: config_directive (string|null), cited_sentence (string), confidence (float). "
            "Never output shell commands.\n\n"
            f"Advisory ({advisory_id}):\n{advisory_text[:3000]}"
        )
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.post(
                f"{settings.llm_base_url.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {settings.llm_api_key}"},
                json={
                    "model": settings.llm_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "response_format": {"type": "json_object"},
                },
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            directive = parsed.get("config_directive")
            cited = parsed.get("cited_sentence", "")
            confidence = float(parsed.get("confidence", 0.8))
            if directive:
                extra_exposed.append({"config_contains": directive})
                extra_mitigated.append({"config_absent": directive})
            if cited:
                citations.append({"sentence": cited, "condition": f"config_contains: {directive}"})
    else:
        # Deterministic offline fallback: extract directive in backticks/quotes if mentioned
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", advisory_text) if s.strip()]
        for s in sentences:
            m = re.search(r"[`'\"]([a-zA-Z0-9_]+;?)[`'\"]", s)
            if m and ("config" in s.lower() or "directive" in s.lower() or "module" in s.lower() or "enabled" in s.lower()):
                directive = m.group(1)
                extra_exposed.append({"config_contains": directive})
                extra_mitigated.append({"config_absent": directive})
                citations.append({"sentence": s, "condition": f"config_contains: {directive}"})
                confidence = 0.78
                break
        if not citations and sentences:
            citations.append({"sentence": sentences[0], "condition": "version_below_fixed: true"})

    rule_path, report = generate_version_rule(
        advisory_id=advisory_id,
        package=package,
        os_id=os_id,
        fixed_version=fixed_version,
        title=f"AI-drafted rule for {advisory_id} ({package})",
        is_backport=("ubuntu" in os_id or "debian" in os_id),
        rules_dir=rules_dir,
        extra_exposed_conditions=extra_exposed,
        extra_mitigated_conditions=extra_mitigated,
        citations=citations,
    )
    return {
        "rule_id": report.rule_id,
        "rule_path": str(rule_path),
        "fixture_passed": report.passed,
        "details": report.details,
        "citations": citations,
        "confidence": confidence,
        "drafted_by_ai": True,
        "approved": False,
    }
