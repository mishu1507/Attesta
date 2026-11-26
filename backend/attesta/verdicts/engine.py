import re
from dataclasses import dataclass, field
from typing import Any

from attesta.models import VerdictState
from attesta.rules.schema import RuleCondition, RuleDefinition


def _parse_version_tuple(ver: str) -> tuple[tuple[int, ...], str]:
    """Extract leading numeric version tuple and remaining distro suffix."""
    cleaned = ver.strip().lstrip("v")
    match = re.match(r"^(\d+(?:\.\d+)*)(.*)$", cleaned)
    if not match:
        return ((0,), cleaned)
    nums = tuple(int(p) for p in match.group(1).split("."))
    return (nums, match.group(2))


def compare_versions(installed: str, fixed: str) -> int:
    """Return -1 if installed < fixed, 0 if equal, 1 if installed > fixed.

    Handles both upstream semver (e.g. 1.26.2) and distro backport strings
    like '1.18.0-6ubuntu14.5' vs '1.18.0-6ubuntu14.4'.
    """
    inst_nums, inst_suffix = _parse_version_tuple(installed)
    fix_nums, fix_suffix = _parse_version_tuple(fixed)

    max_len = max(len(inst_nums), len(fix_nums))
    inst_pad = inst_nums + (0,) * (max_len - len(inst_nums))
    fix_pad = fix_nums + (0,) * (max_len - len(fix_nums))

    if inst_pad < fix_pad:
        return -1
    if inst_pad > fix_pad:
        return 1

    # Same upstream numbers: compare distro revision tokens naturally
    def tokenize(s: str) -> list[int | str]:
        return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s) if t]

    t_inst = tokenize(inst_suffix)
    t_fix = tokenize(fix_suffix)
    for a, b in zip(t_inst, t_fix):
        if type(a) is not type(b):
            a_s, b_s = str(a), str(b)
            if a_s != b_s:
                return -1 if a_s < b_s else 1
        elif a != b:
            return -1 if a < b else 1
    if len(t_inst) != len(t_fix):
        return -1 if len(t_inst) < len(t_fix) else 1
    return 0


@dataclass
class VerdictResult:
    state: VerdictState
    reasons: list[str] = field(default_factory=list)
    missing_facts: list[str] = field(default_factory=list)


def _eval_condition(
    cond: RuleCondition,
    rule: RuleDefinition,
    facts: dict[str, Any],
) -> tuple[bool | None, str]:
    """Evaluate a single condition deterministically.

    Returns (True/False, reason) or (None, missing_fact_name) when evidence is missing.
    """
    os_id = facts.get("os_id") or "default"
    pkg_version = facts.get("package_version")
    config_text = facts.get("config_text")
    loaded_modules = facts.get("loaded_modules")
    used_symbols = facts.get("used_symbols")
    active_services = facts.get("active_services")

    if cond.version_below_fixed is not None:
        if pkg_version is None:
            return (None, "package_version")
        fixed_ver = rule.backport_fixed_versions.get(os_id) or rule.fixed_versions.get(os_id) or rule.fixed_versions.get("default")
        if not fixed_ver:
            return (None, f"fixed_version_for_{os_id}")
        is_below = compare_versions(str(pkg_version), str(fixed_ver)) < 0
        matched = is_below if cond.version_below_fixed else not is_below
        return (matched, f"installed {rule.applies_to.package}={pkg_version} vs fixed={fixed_ver}")

    if cond.config_contains is not None:
        if config_text is None:
            return (None, "config_text")
        found = bool(re.search(cond.config_contains, config_text, re.MULTILINE))
        return (found, f"config_contains '{cond.config_contains}': {found}")

    if cond.config_absent is not None:
        if config_text is None:
            return (None, "config_text")
        absent = not bool(re.search(cond.config_absent, config_text, re.MULTILINE))
        return (absent, f"config_absent '{cond.config_absent}': {absent}")

    if cond.module_loaded is not None:
        if loaded_modules is None:
            return (None, "loaded_modules")
        loaded = cond.module_loaded in loaded_modules
        return (loaded, f"module_loaded '{cond.module_loaded}': {loaded}")

    if cond.module_absent is not None:
        if loaded_modules is None:
            return (None, "loaded_modules")
        absent = cond.module_absent not in loaded_modules
        return (absent, f"module_absent '{cond.module_absent}': {absent}")

    if cond.reachability_symbol_used is not None:
        if used_symbols is None:
            return (None, "used_symbols")
        used = cond.reachability_symbol_used in used_symbols
        return (used, f"reachability_symbol_used '{cond.reachability_symbol_used}': {used}")

    if cond.reachability_symbol_absent is not None:
        if used_symbols is None:
            return (None, "used_symbols")
        absent = cond.reachability_symbol_absent not in used_symbols
        return (absent, f"reachability_symbol_absent '{cond.reachability_symbol_absent}': {absent}")

    if cond.service_active is not None:
        if active_services is None:
            return (None, "active_services")
        active = cond.service_active in active_services
        return (active, f"service_active '{cond.service_active}': {active}")

    return (None, "unknown_condition")


def evaluate_verdict(rule: RuleDefinition, facts: dict[str, Any]) -> VerdictResult:
    """Deterministic verdict engine. Never uses an LLM and never treats Unknown as safe."""
    if facts.get("collection_error"):
        return VerdictResult(
            state=VerdictState.UNKNOWN,
            reasons=[f"Collection failed: {facts['collection_error']}"],
            missing_facts=["collection"],
        )

    asset_type = facts.get("asset_type", "host")
    if asset_type not in rule.applies_to.asset_types:
        return VerdictResult(
            state=VerdictState.NOT_APPLICABLE,
            reasons=[f"Asset type '{asset_type}' not in rule applies_to {rule.applies_to.asset_types}"],
        )

    os_id = facts.get("os_id")
    if rule.applies_to.os and os_id and os_id not in rule.applies_to.os:
        return VerdictResult(
            state=VerdictState.NOT_APPLICABLE,
            reasons=[f"OS '{os_id}' not in rule applies_to {rule.applies_to.os}"],
        )

    if facts.get("package_present") is False:
        return VerdictResult(
            state=VerdictState.NOT_APPLICABLE,
            reasons=[f"Package '{rule.applies_to.package}' is not installed/present"],
        )

    pkg_version = facts.get("package_version")
    if pkg_version is None:
        return VerdictResult(
            state=VerdictState.UNKNOWN,
            reasons=[f"Missing package_version for '{rule.applies_to.package}'"],
            missing_facts=["package_version"],
        )

    # 1. Check upstream patch or distro backport patch first
    effective_os = os_id or "default"
    backport_fixed = rule.backport_fixed_versions.get(effective_os)
    upstream_fixed = rule.fixed_versions.get(effective_os) or rule.fixed_versions.get("default")

    if backport_fixed and compare_versions(str(pkg_version), str(backport_fixed)) >= 0:
        # Check if upstream is older than upstream_fixed (true backport) or already >= upstream_fixed
        if upstream_fixed and compare_versions(str(pkg_version), str(upstream_fixed)) < 0:
            return VerdictResult(
                state=VerdictState.BACKPORT_PATCHED,
                reasons=[
                    f"{rule.applies_to.package}={pkg_version} meets {effective_os} backport fix >={backport_fixed}"
                ],
            )
        return VerdictResult(
            state=VerdictState.PATCHED,
            reasons=[f"{rule.applies_to.package}={pkg_version} >= fixed {backport_fixed}"],
        )

    if upstream_fixed and compare_versions(str(pkg_version), str(upstream_fixed)) >= 0:
        return VerdictResult(
            state=VerdictState.PATCHED,
            reasons=[f"{rule.applies_to.package}={pkg_version} >= fixed {upstream_fixed}"],
        )

    # 2. Check config/reachability mitigations
    if rule.mitigated_if:
        mitigation_reasons: list[str] = []
        mitigation_missing: list[str] = []
        all_mitigated = True
        for cond in rule.mitigated_if:
            ok, msg = _eval_condition(cond, rule, facts)
            if ok is None:
                mitigation_missing.append(msg)
                all_mitigated = False
            elif not ok:
                all_mitigated = False
            else:
                mitigation_reasons.append(msg)
        if all_mitigated and mitigation_reasons:
            return VerdictResult(
                state=VerdictState.MITIGATED_BY_CONFIG,
                reasons=mitigation_reasons,
            )

    # 3. Evaluate exposed_if conditions
    exposed_reasons: list[str] = []
    missing_facts: list[str] = []
    for cond in rule.exposed_if:
        ok, msg = _eval_condition(cond, rule, facts)
        if ok is None:
            missing_facts.append(msg)
        elif not ok:
            return VerdictResult(
                state=VerdictState.MITIGATED_BY_CONFIG,
                reasons=[f"Exposure condition not met: {msg}"],
            )
        else:
            exposed_reasons.append(msg)

    if missing_facts:
        return VerdictResult(
            state=VerdictState.UNKNOWN,
            reasons=[f"Insufficient facts to prove safety: missing {', '.join(missing_facts)}"],
            missing_facts=missing_facts,
        )

    return VerdictResult(
        state=VerdictState.EXPOSED,
        reasons=exposed_reasons or [f"{rule.applies_to.package}={pkg_version} is below fixed version"],
    )
