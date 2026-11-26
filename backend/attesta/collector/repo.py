import json
import re
from pathlib import Path
from typing import Any

from attesta.rules.schema import RuleDefinition


def collect_repo_facts(repo_path: str | Path, rule: RuleDefinition) -> dict[str, Any]:
    """Read-only repository scanner for lockfiles and basic PHP/JS symbol reachability."""
    root = Path(repo_path)
    if not root.exists():
        return {"asset_type": "repo", "collection_error": f"Repo path not found: {root}"}

    facts: dict[str, Any] = {"asset_type": "repo", "package_present": False, "used_symbols": []}
    pkg = rule.applies_to.package

    # 1. Check composer.lock
    composer_lock = root / "composer.lock"
    if composer_lock.exists():
        data = json.loads(composer_lock.read_text(encoding="utf-8"))
        for entry in data.get("packages", []) + data.get("packages-dev", []):
            if entry.get("name") == pkg:
                facts["package_present"] = True
                facts["package_version"] = str(entry.get("version", "")).lstrip("v")
                break

    # 2. Check package-lock.json if not found in composer.lock
    pkg_lock = root / "package-lock.json"
    if not facts["package_present"] and pkg_lock.exists():
        data = json.loads(pkg_lock.read_text(encoding="utf-8"))
        packages = data.get("packages", {})
        for key, entry in packages.items():
            if key == f"node_modules/{pkg}" or entry.get("name") == pkg:
                facts["package_present"] = True
                facts["package_version"] = str(entry.get("version", "")).lstrip("v")
                break

    if not facts["package_present"]:
        return facts

    # 3. Reachability scan across app/ and src/ PHP files (excluding vendor/)
    target_symbols: set[str] = set()
    for cond in rule.exposed_if + rule.mitigated_if:
        if cond.reachability_symbol_used:
            target_symbols.add(cond.reachability_symbol_used)
        if cond.reachability_symbol_absent:
            target_symbols.add(cond.reachability_symbol_absent)

    if target_symbols:
        found: set[str] = set()
        for php_file in root.rglob("*.php"):
            if "vendor" in php_file.parts:
                continue
            try:
                content = php_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for sym in target_symbols:
                if re.search(re.escape(sym), content):
                    found.add(sym)
        facts["used_symbols"] = sorted(found)

    return facts
