"""Local Linux baseline. No remote targets or configuration changes."""
import platform
import stat
import subprocess
from collections import Counter
from pathlib import Path
from uuid import uuid4

import typer

from attesta.evidence.ledger import append_evidence
from attesta.malware.commands import output, session

app = typer.Typer(help="Assess this Linux environment against a local baseline.")

# This is a conservative starter policy, not a compliance certification.
KERNEL = {
    "kernel/randomize_va_space": ({"2"}, "high", "Enable full address space randomization."),
    "kernel/dmesg_restrict": ({"1"}, "medium", "Restrict access to kernel log contents."),
    "kernel/kptr_restrict": ({"1", "2"}, "medium", "Restrict kernel pointer visibility."),
    "fs/protected_hardlinks": ({"1"}, "medium", "Enable protected hard links."),
    "fs/protected_symlinks": ({"1"}, "medium", "Enable protected symbolic links."),
    "net/ipv4/conf/all/accept_redirects": ({"0"}, "medium", "Review IPv4 redirect acceptance."),
    "net/ipv4/conf/all/send_redirects": ({"0"}, "medium", "Review redirect sending on non-router hosts."),
    "net/ipv4/conf/all/accept_source_route": ({"0"}, "medium", "Disable IPv4 source routing."),
    "net/ipv4/tcp_syncookies": ({"1", "2"}, "medium", "Review SYN cookie protection."),
}
SSH = {
    "permitrootlogin": ("no", "high", "Verify a working non-root admin login before restricting root."),
    "passwordauthentication": ("no", "medium", "Verify alternate access before disabling password logins."),
    "permitemptypasswords": ("no", "high", "Disallow SSH accounts with empty passwords."),
    "x11forwarding": ("no", "low", "Disable X11 forwarding unless required."),
}


def effective_ssh():
    executable = Path("/usr/sbin/sshd")
    if not executable.exists():
        return {}
    try:
        proc = subprocess.run([str(executable), "-T"], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=5, text=True, check=True,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        return dict(line.split(None, 1) for line in proc.stdout.splitlines() if " " in line)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {}


def assess(root, ssh):
    checks = []

    def add(name, severity, observed, expected, passed, advice):
        status = "unknown" if passed is None else ("pass" if passed else "fail")
        checks.append(dict(id=name, status=status, severity=severity, observed=observed,
                           expected=expected, recommendation=advice))

    for name, (allowed, severity, advice) in KERNEL.items():
        try:
            actual = (root / "proc/sys" / name).read_text().strip()
        except (OSError, UnicodeError):
            actual = None
        add(name.replace("/", "."), severity, actual, sorted(allowed),
            actual in allowed if actual else None, advice)

    for name, (value, severity, advice) in SSH.items():
        actual = ssh.get(name)
        add("ssh." + name, severity, actual, value, actual == value if actual else None, advice)

    for name, forbidden in (("passwd", 0o022), ("group", 0o022), ("shadow", 0o037),
                            ("gshadow", 0o037), ("sudoers", 0o027), ("ssh/sshd_config", 0o022)):
        expected = f"root owner, no bits in {forbidden:04o}"
        try:
            info = (root / "etc" / name).lstat()
            regular = stat.S_ISREG(info.st_mode)
            actual = f"uid={info.st_uid}, mode={stat.S_IMODE(info.st_mode):04o}" if regular else None
            passed = (info.st_uid == 0 and not (info.st_mode & forbidden)) if regular else None
        except OSError:
            actual = passed = None
        add("/etc/" + name, "high", actual, expected, passed,
            "Review file owner and permissions against the distribution defaults.")

    try:
        users = [line.split(":") for line in (root / "etc/passwd").read_text().splitlines() if line]
        if not users or any(len(u) != 7 or not u[2].isdigit() for u in users):
            raise ValueError()
        roots = [u for u in users if int(u[2]) == 0]
        unique = len(roots) == 1 and roots[0][0] == "root"
        empty = sum(u[1] == "" for u in users)
    except (OSError, ValueError, UnicodeError):
        unique = empty = None
    add("accounts.uid0", "high", unique, True, unique, "Review local UID zero assignments.")
    add("accounts.empty_passwd_field", "high", empty, 0, empty == 0 if empty is not None else None,
        "Review empty local passwd fields. Shadow passwords are not read.")
    counts = dict(Counter(c["status"] for c in checks))
    return dict(id=uuid4().hex, profile="linux-local-v1", checks=checks, counts=counts,
                coverage="incomplete" if counts.get("unknown") else "complete")


@app.command("assess")
def run(config: list[str] = typer.Option([], "--config", help="Override a local module path, e.g. php=/etc/php.ini"),
        base_only: bool = typer.Option(False, "--base-only")):
    """Assess the local Linux namespace. No host configuration is modified."""
    if platform.system() != "Linux":
        typer.echo("Linux required. Containers assess only their own namespace.", err=True)
        raise typer.Exit(1)
    from attesta.service_checks import PATHS
    overrides = {}
    for pair in config:
        name, _, value = pair.partition("=")
        if name not in PATHS or not value or name in overrides or base_only:
            raise typer.BadParameter("Use one module=path per service. Modules: " + ", ".join(PATHS))
        overrides[name] = Path(value)
    report = local_report(overrides, base_only)
    with session() as db:
        append_evidence(db, event_type="hardening_assessment", subject_id=report["id"], payload=report)
        db.commit()
    output(report)
    if report["counts"].get("unknown"):
        raise typer.Exit(3)
    if report["counts"].get("fail"):
        raise typer.Exit(2)


def local_report(overrides=None, base_only=False):
    from attesta.service_checks import service_checks
    report = assess(Path("/"), effective_ssh())
    if not base_only:
        report["checks"].extend(service_checks(overrides))
        report["profile"] = "linux-services-v3"
        report["counts"] = dict(Counter(c["status"] for c in report["checks"]))
        report["coverage"] = "incomplete" if report["counts"].get("unknown") else "complete"
    return report
