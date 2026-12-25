import importlib.util
from pathlib import Path
import sys

import pytest


@pytest.fixture
def launcher(monkeypatch):
    source = Path(__file__).resolve().parents[2] / "scripts" / "start.py"
    spec = importlib.util.spec_from_file_location("launcher", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ready", lambda: None)
    return module


@pytest.mark.parametrize("existing", [True, False])
def test_guided_demo(launcher, monkeypatch, existing):
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        if kwargs.get("capture"):
            return '{"assets":5,"ledger":{"records":5}}' if existing else '{"assets":0,"ledger":{"records":0}}'

    monkeypatch.setattr(launcher, "run", run)
    monkeypatch.setattr(sys, "argv", ["start.py", "--guided"])
    monkeypatch.setattr("builtins.input", lambda _: "1")
    launcher.main()
    assert all("attesta-demo" in args for args in calls if "-p" in args)
    assert any(args[-2:] == ("demo", "--once") for args in calls) == (not existing)


def test_local_upgrades_installer_before_project(launcher, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(launcher.shutil, "which", lambda name: None)
    monkeypatch.setattr(launcher, "run", lambda *args, **kwargs: calls.append(args))
    launcher.local()
    python = calls[1][0]
    assert str(python).startswith(str(tmp_path / ".attesta-local" / "venv"))
    assert calls[1] == (python, "-m", "pip", "install", "--upgrade", "pip>=26.2,<27")
    assert calls[2] == (python, "-m", "pip", "install", ".")


def test_uninstall_preserves_volumes(launcher, monkeypatch):
    calls = []
    monkeypatch.setattr(launcher, "run", lambda *args, **kwargs: calls.append(args))
    monkeypatch.setattr(sys, "argv", ["start.py", "uninstall"])
    launcher.main()
    assert calls[-1] == ("docker", "compose", "-p", "attesta-local", "-f", "docker-compose.yml", "down")


def test_rollback_checks_both_images_before_retagging(launcher, monkeypatch):
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        if args[-1] == "attesta-demo-frontend:previous":
            raise FileNotFoundError

    monkeypatch.setattr(launcher, "run", run)
    monkeypatch.setattr(sys, "argv", ["start.py", "rollback", "--demo"])
    with pytest.raises(FileNotFoundError):
        launcher.main()
    assert not any("tag" in args or "up" in args for args in calls)
