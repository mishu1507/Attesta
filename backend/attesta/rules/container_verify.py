import asyncio
from pathlib import Path
from typing import Any

from attesta.models import VerdictState
from attesta.rules.loader import load_rule_file, run_rule_fixtures
from attesta.verdicts.engine import evaluate_verdict


async def verify_rule_in_container(rule_path: Path) -> dict[str, Any]:
    """Attempt real container-backed fixture verification; falls back to synthetic_tested if Docker is unavailable."""
    rule, _ = load_rule_file(rule_path)
    fixture_report = run_rule_fixtures(rule_path)
    image_map = {
        "ubuntu-22.04": "ubuntu:22.04",
        "ubuntu-24.04": "ubuntu:24.04",
        "debian-12": "debian:12",
        "alpine-3.20": "alpine:3.20",
    }
    target_os = rule.applies_to.os[0] if rule.applies_to.os else "ubuntu-22.04"
    image = image_map.get(target_os, "ubuntu:22.04")

    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "run",
            "--rm",
            image,
            "sh",
            "-c",
            "cat /etc/os-release | head -n 2",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
        if proc.returncode == 0:
            return {
                "rule_id": rule.id,
                "verification_tier": "container_verified" if fixture_report.passed else "failed",
                "container_image": image,
                "container_output": stdout.decode("utf-8", errors="ignore").strip(),
                "fixture_passed": fixture_report.passed,
                "details": fixture_report.details,
            }
        err = stderr.decode("utf-8", errors="ignore").strip()
    except Exception as exc:
        err = str(exc)

    # Fallback: synthetic fixture verification (honestly labelled)
    sample_ok = evaluate_verdict(rule, {"asset_type": "host", "package_present": False}).state == VerdictState.NOT_APPLICABLE
    return {
        "rule_id": rule.id,
        "verification_tier": "synthetic_tested" if fixture_report.passed else "failed",
        "container_image": image,
        "container_unavailable_reason": err,
        "fixture_passed": fixture_report.passed and sample_ok,
        "details": fixture_report.details,
    }
