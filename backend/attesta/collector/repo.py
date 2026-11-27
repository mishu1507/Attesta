import json
import re
from pathlib import Path
from typing import Any

from attesta.rules.schema import RuleDefinition


def _strip_comments(code: str) -> str:
    """Strip single-line and block comments so dead commented references don't cause false positives."""
    no_block = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    return re.sub(r"(?m)^\s*(//|#).*$", "", no_block)


def _extract_python_req_version(path: Path, pkg: str) -> str | None:
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(rf"^\s*{re.escape(pkg)}\s*==\s*([^\s;#]+)", line, re.IGNORECASE)
        if m:
            return m.group(1)
    return None


def collect_repo_facts(repo_path: str | Path, rule: RuleDefinition) -> dict[str, Any]:
    """Read-only repository scanner supporting Composer, npm/pnpm, Python lockfiles, and comment-aware reachability."""
    root = Path(repo_path)
    if not root.exists():
        return {"asset_type": "repo", "collection_error": f"Repo path not found: {root}"}

    facts: dict[str, Any] = {"asset_type": "repo", "package_present": False, "used_symbols": []}
    pkg = rule.applies_to.package

    # 1. Composer (composer.lock)
    composer_lock = root / "composer.lock"
    if composer_lock.exists():
        data = json.loads(composer_lock.read_text(encoding="utf-8"))
        for entry in data.get("packages", []) + data.get("packages-dev", []):
            if entry.get("name") == pkg:
                facts["package_present"] = True
                facts["package_version"] = str(entry.get("version", "")).lstrip("v")
                facts["lockfile"] = "composer.lock"
                break

    # 2. npm (package-lock.json)
    pkg_lock = root / "package-lock.json"
    if not facts["package_present"] and pkg_lock.exists():
        data = json.loads(pkg_lock.read_text(encoding="utf-8"))
        for key, entry in data.get("packages", {}).items():
            if key == f"node_modules/{pkg}" or entry.get("name") == pkg:
                facts["package_present"] = True
                facts["package_version"] = str(entry.get("version", "")).lstrip("v")
                facts["lockfile"] = "package-lock.json"
                break

    # 3. pnpm (pnpm-lock.yaml)
    pnpm_lock = root / "pnpm-lock.yaml"
    if not facts["package_present"] and pnpm_lock.exists():
        raw = pnpm_lock.read_text(encoding="utf-8", errors="ignore")
        m = re.search(rf"['\"]?{re.escape(pkg)}@([0-9][^'\":\s(]+)", raw)
        if m:
            facts["package_present"] = True
            facts["package_version"] = m.group(1)
            facts["lockfile"] = "pnpm-lock.yaml"

    # 4. Python (requirements.txt / poetry.lock / uv.lock)
    if not facts["package_present"]:
        py_ver = _extract_python_req_version(root / "requirements.txt", pkg)
        if py_ver:
            facts["package_present"] = True
            facts["package_version"] = py_ver
            facts["lockfile"] = "requirements.txt"
        else:
            for lock_name in ("uv.lock", "poetry.lock"):
                lp = root / lock_name
                if lp.exists():
                    txt = lp.read_text(encoding="utf-8", errors="ignore")
                    m = re.search(
                        rf'name\s*=\s*"{re.escape(pkg)}"\s+version\s*=\s*"([^"]+)"',
                        txt,
                        re.IGNORECASE,
                    )
                    if m:
                        facts["package_present"] = True
                        facts["package_version"] = m.group(1)
                        facts["lockfile"] = lock_name
                        break

    if not facts["package_present"]:
        return facts

    # 5. Comment-aware reachability scan across PHP / JS / TS / Py files
    target_symbols: set[str] = set()
    for cond in rule.exposed_if + rule.mitigated_if:
        if cond.reachability_symbol_used:
            target_symbols.add(cond.reachability_symbol_used)
        if cond.reachability_symbol_absent:
            target_symbols.add(cond.reachability_symbol_absent)

    if target_symbols:
        found: set[str] = set()
        for src_file in root.rglob("*"):
            if src_file.suffix not in {".php", ".js", ".ts", ".tsx", ".py"}:
                continue
            if any(part in {"vendor", "node_modules", ".git", "__pycache__"} for part in src_file.parts):
                continue
            try:
                cleaned = _strip_comments(src_file.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                continue
            for sym in target_symbols:
                if re.search(re.escape(sym), cleaned):
                    found.add(sym)
        facts["used_symbols"] = sorted(found)

    return facts
