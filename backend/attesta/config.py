from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ATTESTA_", env_file=".env", extra="ignore")

    app_name: str = "Attesta"
    env: str = "dev"
    database_url: str = "sqlite:///./attesta.db"
    rules_dir: Path = Path("rules")
    evidence_key_path: Path = Path(".attesta_ed25519.key")
    nvd_api_key: str | None = None
    github_token: str | None = None
    llm_api_key: str | None = None
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    ssh_timeout_seconds: int = 20
    ssh_key_path: str | None = None
    drift_interval_seconds: int = 0  # Set >0 (e.g. 300) to enable background drift re-verification
    feed_sync_interval_seconds: int = 0  # Set >0 (e.g. 3600) to enable background feed sync
    auto_remediate: bool = False  # Always off by default per security policy
    enable_remote_apply: bool = False  # Must be explicitly enabled for one-click apply


settings = Settings()
