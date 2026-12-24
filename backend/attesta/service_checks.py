"""Selected local configuration directives only. Never execute or return config text."""
import json
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509

PATHS = {
    "login": "/etc/login.defs",
    "journal": "/etc/systemd/journald.conf",
    "audit": "/etc/audit/auditd.conf",
    "apt": "/etc/apt/apt.conf.d/20auto-upgrades",
    "ufw": "/etc/ufw/ufw.conf",
    "firewall": "/etc/default/ufw",
    "nginx": "/etc/nginx/nginx.conf",
    "apache": "/etc/apache2/conf-enabled/security.conf",
    "php": "/etc/php.ini",
    "postgres": "/etc/postgresql/postgresql.conf",
    "mysql": "/etc/mysql/mysql.conf.d/mysqld.cnf",
    "redis": "/etc/redis/redis.conf",
    "docker": "/etc/docker/daemon.json",
    "laravel": "/var/www/html/.env",
    "certificate": "/etc/ssl/certs/server.pem",
}
# module, directive, accepted values, priority, operator guidance
POLICY = [
    ("login", "UMASK", "027|077|0027|0077", "medium", "Review creation defaults for new accounts and shared folders."),
    ("login", "ENCRYPT_METHOD", "yescrypt|sha512", "medium", "Check the distribution password policy and PAM configuration separately."),
    ("journal", "Storage", "persistent", "medium", "Check log retention across restarts and available disk capacity."),
    ("journal", "Seal", "yes|true|1|on", "medium", "Verify journal sealing keys are provisioned and verification material is kept separately."),
    ("audit", "write_logs", "yes", "high", "Check that audit events reach protected storage."),
    ("audit", "disk_full_action", "single|halt|exec", "medium", "Plan an audit disk exhaustion response with the availability owner before changes."),
    ("apt", "APT::Periodic::Update-Package-Lists", "1", "medium", "Verify daily package index refresh and inspect timer status."),
    ("apt", "APT::Periodic::Unattended-Upgrade", "1", "medium", "Review update windows, permitted origins and restart policy."),
    ("docker", "live-restore", "true", "low", "Check workload compatibility and daemon restart behavior."),
    ("php", "session.use_strict_mode", "on|1|true", "medium", "Review session ID validation with the application owner."),
    ("postgres", "log_disconnections", "on|true|1", "low", "Review connection audit requirements and log retention."),
    ("laravel", "SESSION_HTTP_ONLY", "true|1|(true)", "medium", "Review session cookie visibility and cached settings."),
    ("ufw", "ENABLED", "yes", "high", "Check management access and confirm UFW starts with the host."),
    ("firewall", "DEFAULT_INPUT_POLICY", "drop|reject", "high", "Review required ingress before restricting defaults."),
    ("firewall", "DEFAULT_FORWARD_POLICY", "drop|reject", "medium", "Review forwarding requirements for routers and containers."),
    ("nginx", "server_tokens", "off", "low", "Suppress detailed server version banners."),
    ("nginx", "autoindex", "off", "medium", "Review directory listing requirements."),
    ("apache", "ServerTokens", "prod|productonly", "low", "Reduce server banner details."),
    ("apache", "ServerSignature", "off", "low", "Suppress signatures on generated pages."),
    ("apache", "TraceEnable", "off", "medium", "Review HTTP TRACE support."),
    ("php", "display_errors", "off|0|false", "medium", "Send production errors to protected logs."),
    ("php", "expose_php", "off|0|false", "low", "Disable PHP version headers."),
    ("php", "allow_url_include", "off|0|false", "high", "Disable remote URL includes."),
    ("php", "session.cookie_httponly", "on|1|true", "medium", "Mark session cookies HttpOnly."),
    ("php", "session.cookie_secure", "on|1|true", "medium", "Require HTTPS for session cookies."),
    ("postgres", "ssl", "on|true|1", "high", "Enable TLS and review client connection policies."),
    ("postgres", "password_encryption", "scram-sha-256", "high", "Review client compatibility and password storage."),
    ("mysql", "local_infile", "off|0|false", "medium", "Restrict loading local files unless required."),
    ("mysql", "require_secure_transport", "on|1|true", "high", "Require secure client transport after compatibility checks."),
    ("redis", "protected-mode", "yes", "high", "Keep protected mode enabled and review client access."),
    ("docker", "no-new-privileges", "true", "high", "Review workloads before restricting privilege changes."),
    ("docker", "icc", "false", "medium", "Review default bridge inter-container communication."),
    ("laravel", "APP_DEBUG", "false|0|(false)", "high", "Disable application debug output in production."),
    ("laravel", "APP_ENV", "production", "medium", "Check the production environment and cached configuration."),
    ("laravel", "SESSION_SECURE_COOKIE", "true|1|(true)", "medium", "Require HTTPS for session cookies."),
]


def read_config(path):
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return None
        with path.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) <= 1024 * 1024:
            return raw.decode("utf8")
    except (OSError, UnicodeError):
        pass
    return None


def directives(text, module, key):
    if not text:
        return []
    if module == "docker":
        try:
            def unique(pairs):
                if len(dict(pairs)) != len(pairs):
                    raise ValueError()
                return dict(pairs)
            value = json.loads(text, object_pairs_hook=unique).get(key)
            return [str(value).lower()] if isinstance(value, bool) else []
        except (ValueError, AttributeError, RecursionError):
            return []
    if module == "nginx":
        text = re.sub(r"(?m)#.*$", "", text)
        return [v.strip().lower() for v in re.findall(
            r"(?:^|(?<=[{};]))\s*" + re.escape(key) + r"\s+([^;{}]+);", text)]
    values = []
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            if module == "journal":
                section = line
                continue
            section = line.lower()
            continue
        if module == "journal" and section != "[Journal]":
            continue
        if module == "apt":
            match = re.fullmatch(re.escape(key) + r'\s+"([0-9]+)"\s*;\s*(?://.*)?', line)
            if match:
                values.append(match[1])
            elif re.match(re.escape(key) + r"\s", line):
                values.append("$unresolved")
            continue
        if module == "audit" and key == "disk_full_action" and re.fullmatch(
                r"disk_full_action\s*=\s*exec\s+/[^\s#]+", line, re.I):
            values.append("exec")
            continue
        if module == "mysql" and section != "[mysqld]":
            continue
        if module in {"php", "mysql"}:
            line = line.split(";", 1)[0]
        line = line.split("#", 1)[0].strip()
        sep = r"\s+" if module in {"apache", "redis", "login"} else r"\s*=\s*"
        flags = 0 if module in {"laravel", "ufw", "firewall", "journal", "login"} else re.I
        match = re.fullmatch(re.escape(key) + sep + r"(.+)", line, flags)
        if match and module == "audit" and key == "disk_full_action" and match[1].lower() == "exec":
            values.append("$unresolved")
        elif match:
            values.append(match[1].strip().strip(chr(34) + chr(39)).lower())
    return values


def service_checks(overrides=None, now=None):
    overrides = overrides or {}
    files = {name: read_config(overrides.get(name, Path(path))) for name, path in PATHS.items()}
    checks = []

    def add(name, value, expected, passed, severity, advice):
        checks.append(dict(id=name, status="unknown" if passed is None else ("pass" if passed else "fail"),
                           observed=value, expected=expected, severity=severity, recommendation=advice))

    for module, key, policy, severity, advice in POLICY:
        values = set(directives(files[module], module, key))
        acceptable = policy.split("|")
        passed = None
        observed = "conflicting directives" if len(values) > 1 else None
        if len(values) == 1:
            raw = values.pop()
            if "$" not in raw:
                passed = raw in acceptable
                observed = raw if passed else "outside policy"
        add(module + "." + key, observed, acceptable, passed, severity, advice)

    protocols = directives(files["nginx"], "nginx", "ssl_protocols")
    allowed = {"tlsv1.2", "tlsv1.3"}
    ok = all(bool(v.split()) and set(v.split()) <= allowed for v in protocols) if protocols else None
    add("tls.nginx_protocols", None if ok is None else ("within policy" if ok else "outside policy"),
        "TLS 1.2 or 1.3 only", ok, "high", "Review TLS versions in each Nginx server context.")
    now = now or datetime.now(timezone.utc)
    expiry = valid = fresh = None
    try:
        cert = x509.load_pem_x509_certificate((files["certificate"] or "").encode())
        expiry = cert.not_valid_after_utc.isoformat()
        valid = cert.not_valid_before_utc <= now < cert.not_valid_after_utc
        fresh = cert.not_valid_after_utc > now + timedelta(days=30)
    except ValueError:
        pass
    add("tls.valid_now", valid, True, valid, "high", "Review the certificate validity window and system clock.")
    add("tls.renewal", expiry, "more than 30 days remaining", fresh, "medium", "Check certificate renewal scheduling.")
    return checks
