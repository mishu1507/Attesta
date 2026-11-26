import shlex
from typing import Any

import asyncssh

from attesta.config import settings
from attesta.rules.schema import RuleDefinition

# Hard allowlist of read-only inspection commands. Rules can never execute arbitrary shell.
PACKAGE_VERSION_COMMANDS = {
    "nginx": "dpkg-query -W -f='${Version}\\n' nginx 2>/dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}\\n' nginx 2>/dev/null || apk info -e nginx 2>/dev/null",
}

CONFIG_DUMP_COMMANDS = {
    "nginx": "nginx -T 2>/dev/null || cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf 2>/dev/null",
}

SERVICE_STATUS_COMMANDS = {
    "nginx": "systemctl is-active nginx 2>/dev/null || pgrep -x nginx >/dev/null && echo active",
}

COMPROMISE_SWEEP_COMMANDS = {
    "recent_tmp_files": "find /tmp /var/tmp /dev/shm -maxdepth 2 -type f -mtime -7 2>/dev/null | head -n 50",
    "listening_sockets": "ss -tulnp 2>/dev/null | head -n 50",
    "recent_passwd_changes": "awk -F: '$3 >= 1000 {print $1\":\"$3\":\"$7}' /etc/passwd 2>/dev/null",
}


async def _run_readonly(conn: asyncssh.SSHClientConnection, cmd: str) -> str:
    res = await conn.run(cmd, check=False, timeout=settings.ssh_timeout_seconds)
    return (res.stdout or "").strip()


async def collect_host_facts_ssh(
    host: str,
    port: int,
    username: str,
    rule: RuleDefinition,
    client_keys: list[str] | None = None,
) -> dict[str, Any]:
    """Collect read-only facts from a target host over SSH using strict allowlisted commands."""
    facts: dict[str, Any] = {"asset_type": "host"}
    pkg = rule.applies_to.package

    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            client_keys=client_keys,
            known_hosts=None,
            connect_timeout=settings.ssh_timeout_seconds,
        ) as conn:
            # 1. OS identification
            os_out = await _run_readonly(
                conn,
                ". /etc/os-release 2>/dev/null && echo \"${ID}-${VERSION_ID}\"",
            )
            if os_out:
                facts["os_id"] = os_out.splitlines()[0].strip().lower()

            # 2. Package version (allowlisted)
            pkg_cmd = PACKAGE_VERSION_COMMANDS.get(
                pkg,
                f"dpkg-query -W -f='${{Version}}\\n' {shlex.quote(pkg)} 2>/dev/null",
            )
            ver_out = await _run_readonly(conn, pkg_cmd)
            if not ver_out:
                facts["package_present"] = False
                return facts

            facts["package_present"] = True
            facts["package_version"] = ver_out.splitlines()[0].strip()

            # 3. Allowlisted verify steps
            for step in rule.verify:
                if step.type == "config_dump" and pkg in CONFIG_DUMP_COMMANDS:
                    cfg = await _run_readonly(conn, CONFIG_DUMP_COMMANDS[pkg])
                    facts["config_text"] = cfg if cfg else None
                elif step.type == "loaded_modules" and pkg == "nginx":
                    mods = await _run_readonly(conn, "nginx -V 2>&1")
                    facts["loaded_modules"] = [mods] if mods else []
                elif step.type == "service_status" and pkg in SERVICE_STATUS_COMMANDS:
                    svc = await _run_readonly(conn, SERVICE_STATUS_COMMANDS[pkg])
                    facts["active_services"] = [pkg] if "active" in svc else []

    except Exception as exc:
        facts["collection_error"] = f"{type(exc).__name__}: {exc}"

    return facts


async def collect_compromise_sweep_ssh(
    host: str,
    port: int,
    username: str,
    client_keys: list[str] | None = None,
) -> dict[str, Any]:
    """Run read-only compromise sweep checks over an exposure window."""
    results: dict[str, Any] = {}
    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            client_keys=client_keys,
            known_hosts=None,
            connect_timeout=settings.ssh_timeout_seconds,
        ) as conn:
            for key, cmd in COMPROMISE_SWEEP_COMMANDS.items():
                out = await _run_readonly(conn, cmd)
                results[key] = [line for line in out.splitlines() if line.strip()]
    except Exception as exc:
        results["error"] = f"{type(exc).__name__}: {exc}"
    return results
