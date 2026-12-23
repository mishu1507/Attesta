import json

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

from attesta import db
from attesta.cli.main import app
from attesta.config import settings
from attesta.malware import commands
from attesta.reports import COLUMNS, render


def test_export_safety():
    row = {field: "  =1+1<script>" for field in COLUMNS}
    sample = dict(total=1, rows=[row], offset=0, generated_at="test", filters={"history": False})
    assert "<script>" not in render(sample, "html")
    assert render(sample, "csv").splitlines()[1].startswith("'  =")
    assert json.loads(render(sample, "json"))["rows"] == [row]


def test_local_console_and_no_overwrite(tmp_path, monkeypatch):
    engine = create_engine("sqlite://")
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(db, "engine", engine)
    monkeypatch.setattr(commands, "SessionLocal", factory)
    monkeypatch.setattr(settings, "evidence_key_path", tmp_path / "ledger.key")
    monkeypatch.setattr(settings, "admin_password_file", tmp_path / "admin.key")
    from attesta import diagnostics
    monkeypatch.setattr(diagnostics, "SessionLocal", factory)
    runner = CliRunner()
    result = runner.invoke(app, ["--no-banner", "console"], input="help\nfindings\ndoctor\nexit\n")
    assert result.exit_code == 0 and "Showing 0 of 0" in result.output
    assert "Ready" in result.output
    filename = tmp_path / "results.json"
    args = ["--no-banner", "report", "--output", str(filename)]
    assert runner.invoke(app, args).exit_code == 0
    assert json.loads(filename.read_text())["total"] == 0
    assert runner.invoke(app, args).exit_code == 1
    engine.dispose()
