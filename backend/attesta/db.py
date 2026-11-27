from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from attesta.config import settings


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, echo=False, future=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, class_=Session, expire_on_commit=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    if settings.database_url.startswith("sqlite"):
        migrations = {
            "assets": [
                ("ssh_key_path", "VARCHAR(512)"),
                ("coverage_level", "VARCHAR(32) DEFAULT 'full'"),
                ("apply_enabled", "BOOLEAN DEFAULT 0"),
                ("monitoring_paused", "BOOLEAN DEFAULT 0"),
                ("push_token", "VARCHAR(64) DEFAULT ''"),
                ("last_facts_snapshot", "JSON"),
                ("last_facts_at", "DATETIME"),
            ],
            "rules": [("status", "VARCHAR(32) DEFAULT 'unreviewed'")],
            "verdicts": [
                ("finding_id", "VARCHAR(160) DEFAULT ''"),
                ("lifecycle_state", "VARCHAR(32) DEFAULT 'matched'"),
                ("unreviewed_rule", "BOOLEAN DEFAULT 0"),
            ],
        }
        with engine.begin() as conn:
            for table, cols_to_add in migrations.items():
                existing = {row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()}
                for col_name, col_def in cols_to_add:
                    if col_name not in existing:
                        conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session
