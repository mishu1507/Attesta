"""Never point destructive schema tests at a developer database."""
import os
import tempfile
from pathlib import Path

_sandbox = tempfile.TemporaryDirectory()
_root = Path(_sandbox.name)
os.environ.update(
    ATTESTA_YARA_ACTIVE_FILE=str(_root / "active.json"),
    ATTESTA_DATABASE_URL="sqlite:///" + (_root / "test.db").as_posix(),
    ATTESTA_ADMIN_PASSWORD_FILE=str(_root / "admin.key"),
    ATTESTA_EVIDENCE_KEY_PATH=str(_root / "evidence.key"),
    ATTESTA_LLM_API_KEY="", ATTESTA_GITHUB_TOKEN="", ATTESTA_NVD_API_KEY="",
    ATTESTA_ENABLE_REMOTE_APPLY="false", ATTESTA_AUTO_REMEDIATE="false",
    ATTESTA_FEED_SYNC_INTERVAL_SECONDS="0", ATTESTA_DRIFT_INTERVAL_SECONDS="0",
)


def pytest_sessionfinish(session, exitstatus):
    from attesta.db import engine
    engine.dispose()
