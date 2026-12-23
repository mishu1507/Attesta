import asyncio
from pathlib import Path
import shlex
from typing import Any

import asyncssh

from attesta.config import settings
from attesta.rules.schema import RuleDefinition


def _ssh_config_files() -> list[str]:
    cfg = Path.home() / ".ssh" / "config"
    return [str(cfg)] if cfg.exists() else []


# Hard allowlist of read-only inspection commands. Rules can never execute arbitrary shell.
PACKAGE_VERSION_COMMANDS = {
    "nginx": "dpkg-query -W -f='${Version}\\n' nginx 2>/dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}\\n' nginx 2>/dev/null || apk info -e nginx 2>/dev/null",
    "apache2": "dpkg-query -W -f='${Version}\\n' apache2 2>/dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}\\n' httpd 2>/dev/null",
    "postgresql": "dpkg-query -W -f='${Version}\\n' postgresql 2>/dev/null || psql --version 2>/dev/null",
    "redis-server": "dpkg-query -W -f='${Version}\\n' redis-server 2>/dev/null || redis-server --version 2>/dev/null",
    "openssh-server": "dpkg-query -W -f='${Version}\\n' openssh-server 2>/dev/null || ssh -V 2>&1",
}

CONFIG_DUMP_COMMANDS = {
    "nginx": "nginx -T 2>/dev/null || cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf 2>/dev/null",
    "apache2": "apache2ctl -S -M 2>/dev/null || cat /etc/apache2/apache2.conf 2>/dev/null",
    "openssh-server": "sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null",
    "redis-server": "cat /etc/redis/redis.conf 2>/dev/null | grep -vE '^(#|$|requirepass|masterauth)'",
    "postgresql": "cat /etc/postgresql/*/main/pg_hba.conf 2>/dev/null | grep -vE '^(#|$)'",
}

SERVICE_STATUS_COMMANDS = {
    "nginx": "systemctl is-active nginx 2>/dev/null || pgrep -x nginx >/dev/null && echo active",
    "apache2": "systemctl is-active apache2 2>/dev/null || pgrep -x apache2 >/dev/null && echo active",
    "openssh-server": "systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null",
    "redis-server": "systemctl is-active redis-server 2>/dev/null || pgrep -x redis-server >/dev/null && echo active",
    "postgresql": "systemctl is-active postgresql 2>/dev/null || pgrep -x postgres >/dev/null && echo active",
}

COMPROMISE_SWEEP_COMMANDS = {
    "recent_tmp_files": "find /tmp /var/tmp /dev/shm -maxdepth 2 -type f -mtime -7 2>/dev/null | head -n 50",
    "listening_sockets": "ss -tulnp 2>/dev/null | head -n 50",
    "recent_passwd_changes": "awk -F: '$3 >= 1000 {print $1\":\"$3\":\"$7}' /etc/passwd 2>/dev/null",
}


async def _run_readonly_asyncssh(conn: asyncssh.SSHClientConnection, cmd: str) -> str:
    res = await conn.run(cmd, check=False, timeout=settings.ssh_timeout_seconds)
    return (res.stdout or "").strip()


async def _run_readonly_system_ssh(
    host: str,
    port: int,
    username: str,
    cmd: str,
    key_path: str | None = None,
) -> str:
    """Fallback to system OpenSSH (uses Windows/macOS/Linux ssh-agent and ~/.ssh/config)."""
    args = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"ConnectTimeout={settings.ssh_timeout_seconds}",
        "-p",
        str(port),
    ]
    if key_path:
        args.extend(["-i", key_path])
    target = f"{username}@{host}" if username else host
    args.extend([target, cmd])

    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=settings.ssh_timeout_seconds + 5)
    if proc.returncode == 255:
        err_msg = stderr.decode("utf-8", errors="ignore").strip() or "SSH connection failed"
        raise ConnectionError(err_msg)
    return stdout.decode("utf-8", errors="ignore").strip()


async def _collect_with_runner(rule: RuleDefinition, run_fn) -> dict[str, Any]:
    facts: dict[str, Any] = {"asset_type": "host"}
    pkg = rule.applies_to.package

    os_out = await run_fn('. /etc/os-release 2>/dev/null && echo "${ID}-${VERSION_ID}"')
    if os_out:
        facts["os_id"] = os_out.splitlines()[0].strip().lower()

    pkg_cmd = PACKAGE_VERSION_COMMANDS.get(
        pkg,
        f"dpkg-query -W -f='${{Version}}\\n' {shlex.quote(pkg)} 2>/dev/null",
    )
    ver_out = await run_fn(pkg_cmd)
    if not ver_out:
        facts["package_present"] = False
        return facts

    facts["package_present"] = True
    facts["package_version"] = ver_out.splitlines()[0].strip()

    for step in rule.verify:
        if step.type == "config_dump" and pkg in CONFIG_DUMP_COMMANDS:
            cfg = await run_fn(CONFIG_DUMP_COMMANDS[pkg])
            facts["config_text"] = cfg if cfg else None
        elif step.type == "loaded_modules" and pkg == "nginx":
            mods = await run_fn("nginx -V 2>&1")
            facts["loaded_modules"] = [mods] if mods else []
        elif step.type == "service_status" and pkg in SERVICE_STATUS_COMMANDS:
            svc = await run_fn(SERVICE_STATUS_COMMANDS[pkg])
            facts["active_services"] = [pkg] if "active" in svc else []

    return facts


async def collect_host_facts_ssh(
    host: str,
    port: int,
    username: str,
    rule: RuleDefinition,
    client_keys: list[str] | None = None,
) -> dict[str, Any]:
    """Collect read-only facts from a target host over SSH using strict allowlisted commands."""
    resolved_keys = client_keys or ([settings.ssh_key_path] if settings.ssh_key_path else None)
    key_for_cli = resolved_keys[0] if resolved_keys else None

    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            client_keys=resolved_keys,
            config=_ssh_config_files(),
            known_hosts=None,
            connect_timeout=settings.ssh_timeout_seconds,
        ) as conn:
            return await _collect_with_runner(rule, lambda c: _run_readonly_asyncssh(conn, c))
    except (asyncssh.KeyImportError, asyncssh.PermissionDenied, OSError):
        # Fallback to system OpenSSH so passphrase-protected keys unlocked in ssh-agent work seamlessly
        try:
            return await _collect_with_runner(
                rule, lambda c: _run_readonly_system_ssh(host, port, username, c, key_for_cli)
            )
        except Exception as exc:
            return {"asset_type": "host", "collection_error": f"{type(exc).__name__}: {exc}"}
    except Exception as exc:
        return {"asset_type": "host", "collection_error": f"{type(exc).__name__}: {exc}"}


async def collect_compromise_sweep_ssh(
    host: str,
    port: int,
    username: str,
    client_keys: list[str] | None = None,
) -> dict[str, Any]:
    """Run read-only compromise sweep checks over an exposure window."""
    results: dict[str, Any] = {}
    key_for_cli = client_keys[0] if client_keys else None
    try:
        async with asyncssh.connect(
            host,
            port=port,
            username=username,
            client_keys=client_keys,
            config=_ssh_config_files(),
            known_hosts=None,
            connect_timeout=settings.ssh_timeout_seconds,
        ) as conn:
            for key, cmd in COMPROMISE_SWEEP_COMMANDS.items():
                out = await _run_readonly_asyncssh(conn, cmd)
                results[key] = [line for line in out.splitlines() if line.strip()]
    except (asyncssh.KeyImportError, asyncssh.PermissionDenied, OSError):
        try:
            for key, cmd in COMPROMISE_SWEEP_COMMANDS.items():
                out = await _run_readonly_system_ssh(host, port, username, cmd, key_for_cli)
                results[key] = [line for line in out.splitlines() if line.strip()]
        except Exception as exc:
            results["error"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        results["error"] = f"{type(exc).__name__}: {exc}"
    return results


async def collect_remote_repo_facts_ssh(
    host: str,
    port: int,
    username: str,
    repo_path: str,
    rule: RuleDefinition,
) -> dict[str, Any]:
    """Read-only inspection of a remote repo's composer.lock and PHP reachability over SSH."""
    import json
    import re

    facts: dict[str, Any] = {"asset_type": "repo", "package_present": False, "used_symbols": []}
    pkg = rule.applies_to.package
    q_path = shlex.quote(repo_path.rstrip("/"))
    try:
        lock_raw = await _run_readonly_system_ssh(host, port, username, f"cat {q_path}/composer.lock 2>/dev/null")
        if not lock_raw:
            return {"asset_type": "repo", "collection_error": f"composer.lock not found at {repo_path}"}
        data = json.loads(lock_raw)
        for entry in data.get("packages", []) + data.get("packages-dev", []):
            if entry.get("name") == pkg:
                facts["package_present"] = True
                facts["package_version"] = str(entry.get("version", "")).lstrip("v")
                break
        if not facts["package_present"]:
            return facts

        php_dump = await _run_readonly_system_ssh(
            host,
            port,
            username,
            f"find {q_path} -path '*/vendor/*' -prune -o -name '*.php' -type f -exec cat {{}} + 2>/dev/null",
        )
        found: list[str] = []
        for cond in rule.exposed_if + rule.mitigated_if:
            sym = cond.reachability_symbol_used or cond.reachability_symbol_absent
            if sym and sym not in found and re.search(re.escape(sym), php_dump):
                found.append(sym)
        facts["used_symbols"] = sorted(found)
    except Exception as exc:
        facts["collection_error"] = f"{type(exc).__name__}: {exc}"
    return facts


DISCOVER_PACKAGES = [
    "nginx",
    "openssh-server",
    "openssl",
    "curl",
    "sudo",
    "apache2",
    "postgresql",
    "redis-server",
    "php",
]


async def discover_server_profile_ssh(
    host: str,
    port: int,
    username: str,
    client_keys: list[str] | None = None,
) -> dict[str, Any]:
    """Read-only server discovery: OS, installed key packages, and active services."""
    key_for_cli = client_keys[0] if client_keys else None
    pkg_list = " ".join(DISCOVER_PACKAGES)
    cmd = (
        '. /etc/os-release 2>/dev/null && echo "OS:${ID}-${VERSION_ID}"; '
        f'for p in {pkg_list}; do v=$(dpkg-query -W -f=\'${{Version}}\' "$p" 2>/dev/null); [ -n "$v" ] && echo "PKG:$p=$v"; done; '
        'systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk \'{print "SVC:" $1}\' | head -n 25; '
        'docker ps --format "CTR:{{.Names}}={{.Image}}" 2>/dev/null | head -n 20'
    )
    try:
        out = await _run_readonly_system_ssh(host, port, username, cmd, key_for_cli)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}

    os_id = "ubuntu-22.04"
    packages: dict[str, str] = {}
    services: list[str] = []
    containers: list[dict[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("OS:"):
            os_id = line[3:].lower()
        elif line.startswith("PKG:"):
            kv = line[4:].split("=", 1)
            if len(kv) == 2 and kv[1]:
                packages[kv[0]] = kv[1]
        elif line.startswith("SVC:"):
            services.append(line[4:].replace(".service", ""))
        elif line.startswith("CTR:"):
            kv = line[4:].split("=", 1)
            if len(kv) == 2:
                containers.append({"name": kv[0], "image": kv[1]})

    return {"os_id": os_id, "packages": packages, "active_services": services, "containers": containers}
