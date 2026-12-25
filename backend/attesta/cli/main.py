import asyncio
import json
from pathlib import Path

import typer
import uvicorn
import yaml
from rich.console import Console
from rich.table import Table

from attesta.malware.commands import app as malware_app
from attesta.recovery_sets import app as recovery_app
from attesta.integrity import app as integrity_app
from attesta.hardening import app as hardening_app
from attesta.protection import app as protection_app
from attesta.fleet import app as fleet_app
from attesta.cli.banner import banner_enabled, print_banner
from attesta.collector.repo import collect_repo_facts
from attesta.collector.ssh import collect_host_facts_ssh
from attesta.rules.loader import load_rule_file, run_rule_fixtures
from attesta.verdicts.engine import evaluate_verdict

app = typer.Typer(name="attesta", help="Attesta: prove vulnerabilities are closed on every host.")
rule_app = typer.Typer(help="Test and inspect YAML exposure rules.")
app.add_typer(rule_app, name="rule")
app.add_typer(malware_app, name="malware")
app.add_typer(hardening_app, name="hardening")
app.add_typer(protection_app, name="protect")
app.add_typer(fleet_app, name="fleet")
app.add_typer(integrity_app, name="integrity")
app.add_typer(recovery_app, name="recovery")
console = Console()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    no_banner: bool = typer.Option(False, "--no-banner", help="Hide the startup banner."),
    banner: bool = typer.Option(False, "--banner", help="Show the banner even when not on a terminal."),
) -> None:
    """Attesta: prove vulnerabilities are closed on every host."""
    if banner_enabled(force=banner, quiet=no_banner):
        print_banner()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


@rule_app.command("test")
def rule_test(rule_path: Path = typer.Argument(..., help="Path to YAML rule file")) -> None:
    """Run vulnerable/fixed/mitigated/unknown fixture tests for a rule."""
    report = run_rule_fixtures(rule_path)
    for line in report.details:
        console.print(line)
    if not report.passed:
        raise typer.Exit(code=1)
    console.print(f"[green]Rule {report.rule_id} passed all fixture tests.[/green]")


@app.command("scan")
def scan(
    rule_path: Path = typer.Argument(..., help="Path to YAML rule file"),
    repo: Path | None = typer.Option(None, help="Local repository path to scan"),
    fixture: Path | None = typer.Option(None, help="Facts YAML file to evaluate locally"),
    ssh_host: str | None = typer.Option(None, help="Remote host to scan via read-only SSH"),
    ssh_user: str = typer.Option("attesta", help="Read-only SSH username"),
    ssh_port: int = typer.Option(22, help="SSH port"),
) -> None:
    """Evaluate a rule against a local repo, fixture, or read-only SSH host."""
    rule_def, _ = load_rule_file(rule_path)
    if fixture:
        facts = yaml.safe_load(fixture.read_text(encoding="utf-8"))
    elif repo:
        facts = collect_repo_facts(repo, rule_def)
    elif ssh_host:
        facts = asyncio.run(collect_host_facts_ssh(ssh_host, ssh_port, ssh_user, rule_def))
    else:
        console.print("[red]Provide one of --repo, --fixture, or --ssh-host[/red]")
        raise typer.Exit(code=2)

    res = evaluate_verdict(rule_def, facts)
    table = Table(title=f"Attesta Verdict: {rule_def.id}")
    table.add_column("State")
    table.add_column("Reasons")
    table.add_row(res.state.value, "\n".join(res.reasons))
    console.print(table)
    console.print_json(json.dumps(facts))


@app.command("ui")
def ui(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start the Attesta API & local web server."""
    uvicorn.run("attesta.api.app:app", host=host, port=port, reload=False)


@app.command("dashboard")
def dashboard(port: int = typer.Option(8080, min=1, max=65535)) -> None:
    """Run the packaged React dashboard and API together on loopback."""
    import sys
    from fastapi.staticfiles import StaticFiles
    from attesta.api.app import app as api

    ui_dir = Path(sys.prefix) / "share" / "attesta" / "dashboard"
    if not (ui_dir / "index.html").is_file():
        typer.echo("Dashboard missing. Build frontend with npm ci and npm run build before "
                   "installing Attesta, or use Docker Compose.", err=True)
        raise typer.Exit(1)
    initialize()
    api.mount("/", StaticFiles(directory=ui_dir, html=True), name="dashboard")
    typer.echo(f"Open http://127.0.0.1:{port}/ as admin. Stop with Ctrl+C.")
    uvicorn.run(api, host="127.0.0.1", port=port)


@app.command("demo")
def demo(host: str = "127.0.0.1", port: int = 8000,
         once: bool = typer.Option(False, "--once", help="Seed and exit without starting a server.")) -> None:
    """Load five synthetic hosts into an empty installation."""
    from attesta.api.app import seed_demo
    from fastapi import HTTPException
    from attesta.db import SessionLocal

    if host not in ("127.0.0.1", "localhost", "::1"):
        raise typer.BadParameter("The demo requires a loopback address")
    initialize()
    with SessionLocal() as db:
        try:
            res = seed_demo(db)
        except HTTPException as error:
            typer.echo(error.detail, err=True)
            raise typer.Exit(1) from error
    console.print(f"[green]Demo seeded:[/green] {res['summary']}")
    if once:
        return
    console.print(f"Open Swagger UI at http://{host}:{port}/docs")
    uvicorn.run("attesta.api.app:app", host=host, port=port, reload=False)


@app.command("local-role")
def local_role(role: str, disable: bool = False) -> None:
    """Create or rotate a local role password. Read it privately from the indicated file."""
    import os
    import secrets
    from attesta.api.access import ROLES, password_path

    if role not in ROLES or (disable and role == "admin"):
        raise typer.BadParameter("Choose operator or auditor, or rotate admin without --disable")
    path = password_path(role)
    if disable:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + secrets.token_hex(8) + ".key")
    with os.fdopen(os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        stream.write(secrets.token_urlsafe(24) + "\n")
    temp.replace(path)
    console.print(str(path.resolve()), markup=False)


def print_digest(data):
    typer.echo(f"Daily health · {data['samples']} samples · {data['recovered']} recoveries")
    if data["stale"]:
        typer.echo("No recent watcher sample. Check attesta health --watch 300.")
    for item in data["issues"]:
        typer.echo(f"{item['severity'].upper()} {item['name']}  {item['detail']}  {item['action']}")
    for name, count in data["recurring"].items():
        typer.echo(f"Recurring: {name} opened {count} times. Check for a repeating cause.")
    for trend in data["trends"]:
        typer.echo(f"{trend['name']} {trend['first']}% to {trend['latest']}%")
    if data["silences"]:
        typer.echo("Active silences: " + ", ".join(data["silences"]))


@app.command("digest")
def daily_digest(as_json: bool = typer.Option(False, "--json")):
    """Summarize the last 24 hourly buckets from the health watcher."""
    from attesta.alerts import digest
    from attesta.malware.commands import session, output
    with session() as db:
        data = digest(db)
    if as_json:
        output(data)
    else:
        print_digest(data)


@app.command("silence")
def silence_alerts(check: str, minutes: int = typer.Option(..., min=0, max=1440)):
    """Pause routine alerts for CHECK or all. Use zero minutes to resume."""
    from attesta.alerts import silence
    from attesta.malware.commands import session, output
    with session() as db:
        output({"expires_unix": silence(db, check, minutes)})


@app.command("health")
def health_command(path: Path = typer.Option(Path("."), "--path"),
                   disk_limit: int = typer.Option(90, min=1, max=100),
                   memory_floor: int = typer.Option(10, min=0, max=100),
                   inode_limit: int = typer.Option(90, min=1, max=100),
                   extra: list[Path] = typer.Option([], "--also"),
                   service: list[str] = typer.Option([], "--service"),
                   required: list[str] = typer.Option([], "--require"),
                   watch: int | None = typer.Option(None, "--watch", min=30, max=86400),
                   confirm: int = typer.Option(2, min=1, max=10),
                   as_json: bool = typer.Option(False, "--json")):
    """Check local health once or emit grouped changes with --watch SECONDS."""
    import time
    from attesta.health import health, watch_events
    from attesta.protection import fingerprint
    from attesta.recovery_sets import SERVICES
    from attesta.malware.commands import session, output
    if set(service) - SERVICES:
        raise typer.BadParameter("Unsupported service. Choose from " + ", ".join(sorted(SERVICES)))
    if set(required) - {"malware", "integrity", "hardening", "backup"}:
        raise typer.BadParameter("Require malware, integrity, hardening or backup")
    profile = fingerprint([[str(p.absolute()) for p in [path, *extra]], disk_limit, memory_floor,
                           inode_limit, sorted(set(service)), sorted(set(required)), confirm, watch])
    while True:
        with session() as db:
            result = health(db, path, disk_limit, memory_floor, services=service, required=required,
                            inode_limit=inode_limit, extra_paths=extra)
            changes = watch_events(db, profile, result, confirm, watch) if watch else None
        if not watch or changes or "digest" in result:
            if as_json:
                output(result if not watch else dict(checked_at=result["checked_at"], changes=changes,
                                                     digest=result.get("digest")))
            else:
                if watch:
                    typer.echo(result["checked_at"])
                if "digest" in result:
                    print_digest(result["digest"])
                for item in changes if watch else result["checks"]:
                    label = "recovered" if item.get("event") == "recovered" else item["severity"]
                    typer.echo(f"{label.upper():9} {item['name']}  {item['detail']}")
                    if item["action"]:
                        typer.echo("          " + item["action"])
        if not watch:
            raise typer.Exit({"ok": 0, "review": 2, "unknown": 3}[result["status"]])
        time.sleep(watch)


@app.command("status")
def local_status(as_json: bool = typer.Option(False, "--json")):
    """Summarize local assessments and verify the evidence ledger."""
    from attesta.overview import overview
    from attesta.malware.commands import session, output
    with session() as db:
        data = overview(db)
    if as_json:
        output(data)
    else:
        table = Table(title="Attesta | Local overview")
        table.add_column("Area")
        table.add_column("Latest result")
        table.add_row("Assets", f"{data['assets']} registered, {data['unassessed']} without verdicts")
        table.add_row("Asset/rule pairs", ", ".join(f"{n} {k}" for k, n in data["verdicts"].items()) or "No verdicts")
        table.add_row("Active jobs", str(data["jobs"]))
        for key in ("malware", "integrity", "hardening", "drill"):
            item = data[key]
            details = "No record" if not item else ", ".join(
                f"{k}={v}" for k, v in item.items() if k != "id" and v is not None)
            table.add_row(key.title(), details)
        ledger = data["ledger"]
        label = "empty" if not ledger["records"] else ("verified" if ledger["valid"] else "INVALID")
        table.add_row("Ledger", f"{label} ({ledger['records']} records)")
        if ledger.get("archived_untrusted"):
            table.add_row("Revoked evidence", f"{ledger['archived_untrusted']} untrusted records archived")
        console.print(table)
    if not data["ledger"]["valid"]:
        raise typer.Exit(1)


@app.command("rotate-exposed")
def rotate_exposed_command(yes: bool = typer.Option(False, "--yes")):
    """Archive compromised evidence and replace only a known revoked key. Stop all writers first."""
    from attesta.config import settings
    from attesta.evidence.rotation import rotate_exposed
    from attesta.malware.commands import session, output
    if not yes:
        typer.confirm("Stop all writers first. Archive revoked records and replace the exposed key?",
                      abort=True)
    with session() as db:
        output(rotate_exposed(db, settings.evidence_key_path))


@app.command("init")
def initialize():
    """Initialize local storage and install missing starter rules without overwriting files."""
    import sys
    from attesta.config import settings
    from attesta.api.access import admin_password
    from attesta.db import init_db
    from attesta.malware.vault import private_write

    source = Path(sys.prefix) / "share" / "attesta" / "rules"
    if not source.is_dir():
        source = Path(__file__).resolve().parents[3] / "rules"
    target = settings.rules_dir
    if source.is_dir() and source.resolve() != target.resolve():
        for file in [*source.glob("*.yaml"), *(source / "fixtures").glob("*.yaml")]:
            destination = target / file.relative_to(source)
            if not destination.exists():
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                private_write(destination, file.read_bytes())
    init_db()
    admin_password()
    typer.echo(f"Local admin password file: {settings.admin_password_file.resolve()}")
    doctor(False)


@app.command("check")
@app.command("doctor")
def doctor(as_json: bool = typer.Option(False, "--json")):
    """Check local storage, rules, YARA and the signed ledger without online services."""
    from attesta.diagnostics import diagnostics
    data = diagnostics()
    if as_json:
        typer.echo(json.dumps(data))
    else:
        for name, result in data["checks"].items():
            typer.echo(f"{name:18} {result}")
        typer.echo("Ready" if data["ready"] else "Review failed checks before use")
    if not data["ready"]:
        raise typer.Exit(1)


@app.command("report")
def report_command(search: str = "", state: str = "", severity: str = "", history: bool = False,
                   fmt: str = typer.Option("json", "--format"), destination: Path | None = typer.Option(None, "--output")):
    """Export filtered findings to JSON, CSV or printable HTML. Never overwrite files."""
    from attesta.reports import report, render, EXPORT_LIMIT
    from attesta.malware.commands import session
    from attesta.malware.vault import private_write
    with session() as db:
        data = report(db, search=search, state=state, severity=severity, history=history, limit=EXPORT_LIMIT)
        body = render(data, fmt)
        if destination:
            private_write(destination, body.encode("utf8"))
            typer.echo(f"Saved {data['total']} findings to {destination}")
        else:
            typer.echo(body)


@app.command("console")
def interactive():
    """Explore local results with Tab completion. No shell commands or remote actions."""
    import sys
    from attesta.malware.commands import session
    from attesta.reports import report
    choices = ["status", "doctor", "findings", "exposed", "unknown", "help", "exit"]
    prompt = None
    if sys.stdin.isatty() and sys.stdout.isatty():
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import FileHistory
        class SafeHistory(FileHistory):
            def store_string(self, string):
                if string in choices:
                    super().store_string(string)
        directory = Path.home() / ".attesta"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        prompt = PromptSession(completer=WordCompleter(choices),
                               history=SafeHistory(str(directory / "console.history")))
    typer.echo("Attesta | Local console   " + " · ".join(choices))
    while True:
        try:
            cmd = (prompt.prompt("attesta> ") if prompt else input("attesta> ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if cmd in {"exit", "quit"}:
            return
        try:
            if cmd == "status":
                local_status(False)
            elif cmd == "doctor":
                doctor(False)
            elif cmd in {"findings", "exposed", "unknown"}:
                with session() as db:
                    data = report(db, state="" if cmd == "findings" else cmd)
                typer.echo(f"Showing {len(data['rows'])} of {data['total']} latest observations")
                for row in data["rows"]:
                    typer.echo("  ".join(ascii(row[k]) for k in ("asset", "rule_id", "state", "severity")))
            else:
                typer.echo("Commands: " + ", ".join(choices))
                typer.echo("For an export, exit and run attesta report --help")
        except typer.Exit:
            typer.echo("Check failed. Run doctor for local diagnostics.")


if __name__ == "__main__":
    app()
