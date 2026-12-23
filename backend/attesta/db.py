from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from attesta.config import settings


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
database_url = make_url(settings.database_url)
if settings.database_password_file and database_url.get_backend_name() == "postgresql":
    database_url = database_url.set(password=settings.database_password_file.read_text().strip())
engine = create_engine(database_url, echo=False, pool_pre_ping=True, future=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, class_=Session, expire_on_commit=False)


def init_db() -> None:
    from attesta import models  # register all mapped tables
    with engine.begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        elif conn.dialect.name == "postgresql":
            conn.exec_driver_sql("SELECT pg_advisory_xact_lock(61723419)")
        conn.exec_driver_sql("CREATE TABLE IF NOT EXISTS attesta_schema (revision INTEGER PRIMARY KEY)")
        applied = conn.exec_driver_sql("SELECT revision FROM attesta_schema ORDER BY revision").scalars().all()
        steps = (_baseline, _job_metadata)
        if applied != list(range(1, len(applied) + 1)) or len(applied) > len(steps):
            raise RuntimeError("Unsupported Attesta schema revision")
        Base.metadata.create_all(bind=conn)
        for version, step in enumerate(steps, 1):
            if version not in applied:
                step(conn)
                conn.execute(text("INSERT INTO attesta_schema VALUES (:revision)"), {"revision": version})


def _baseline(conn):
    migrations = {
        "assets": [
            ("ssh_key_path", "VARCHAR(512)"),
            ("coverage_level", "VARCHAR(32) DEFAULT 'full'"),
            ("apply_enabled", "BOOLEAN DEFAULT FALSE"),
            ("monitoring_paused", "BOOLEAN DEFAULT FALSE"),
            ("push_token", "VARCHAR(64) DEFAULT ''"),
            ("last_facts_snapshot", "JSON"),
            ("last_facts_at", "TIMESTAMP WITH TIME ZONE" if conn.dialect.name == "postgresql" else "DATETIME"),
        ],
        "rules": [("status", "VARCHAR(32) DEFAULT 'unreviewed'")],
        "verdicts": [
            ("finding_id", "VARCHAR(160) DEFAULT ''"),
            ("lifecycle_state", "VARCHAR(32) DEFAULT 'matched'"),
            ("unreviewed_rule", "BOOLEAN DEFAULT FALSE"),
        ],
    }
    for table, cols_to_add in migrations.items():
        existing = {column["name"] for column in inspect(conn).get_columns(table)}
        for col_name, col_def in cols_to_add:
            if col_name not in existing:
                conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def _job_metadata(conn):
    existing = {c["name"] for c in inspect(conn).get_columns("scan_runs")}
    for name in ("requested_by", "failure"):
        if name not in existing:
            conn.exec_driver_sql(f"ALTER TABLE scan_runs ADD COLUMN {name} VARCHAR(128)")


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session
