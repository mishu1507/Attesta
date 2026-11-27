import asyncio
import json
from pathlib import Path

import typer
import uvicorn
import yaml
from rich.console import Console
from rich.table import Table

from attesta.cli.banner import banner_enabled, print_banner
from attesta.collector.repo import collect_repo_facts
from attesta.collector.ssh import collect_host_facts_ssh
from attesta.rules.loader import load_rule_file, run_rule_fixtures
from attesta.verdicts.engine import evaluate_verdict

app = typer.Typer(name="attesta", help="Attesta: prove vulnerabilities are closed on every host.")
rule_app = typer.Typer(help="Test and inspect YAML exposure rules.")
app.add_typer(rule_app, name="rule")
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


@app.command("demo")
def demo(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Seed the 5-host demo scenario and launch Attesta immediately."""
    from attesta.api.app import seed_demo
    from attesta.db import SessionLocal, init_db

    init_db()
    with SessionLocal() as db:
        res = seed_demo(db)
    console.print(f"[green]Demo seeded:[/green] {res['summary']}")
    console.print(f"Open Swagger UI at http://{host}:{port}/docs")
    uvicorn.run("attesta.api.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
