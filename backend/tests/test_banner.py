from typer.testing import CliRunner

from attesta.cli.banner import banner_enabled, build_banner
from attesta.cli.main import app

runner = CliRunner()


def test_banner_contains_name_and_safety_state():
    text = build_banner(width=100, utf8=True, tagline="x").plain
    assert "attesta v" in text
    assert "remote apply: OFF" in text
    assert "██" in text


def test_banner_falls_back_to_ascii_on_narrow_or_non_utf8():
    assert "██" not in build_banner(width=40, utf8=True).plain
    assert "██" not in build_banner(width=120, utf8=False).plain


def test_banner_respects_env_and_flags(monkeypatch):
    monkeypatch.setenv("ATTESTA_NO_BANNER", "1")
    assert not banner_enabled(force=True)
    monkeypatch.delenv("ATTESTA_NO_BANNER")
    assert banner_enabled(force=True)
    assert not banner_enabled(force=True, quiet=True)


def test_cli_prints_banner_when_forced_and_help_without_subcommand():
    res = runner.invoke(app, ["--banner"])
    assert res.exit_code == 0
    assert "Usage" in res.output


def test_scan_stdout_stays_clean_json_without_banner():
    res = runner.invoke(app, ["--no-banner", "scan", "rules/nginx-mp4-rce.yaml", "--fixture", "rules/fixtures/nginx_vuln.yaml"])
    assert res.exit_code == 0
    assert "attesta v" not in res.output
