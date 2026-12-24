"""An interrupted migration must leave a retryable database."""
import pytest
from sqlalchemy import create_engine, inspect
from attesta import db


def test_interrupted_upgrade(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + (tmp_path / "upgrade.db").as_posix())
    monkeypatch.setattr(db, "engine", engine)
    original = db._job_metadata

    def interrupt(conn):
        original(conn)
        conn.exec_driver_sql("CREATE TABLE partial_upgrade (id INTEGER)")
        raise KeyboardInterrupt()

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE retained (id INTEGER)")
            conn.exec_driver_sql("INSERT INTO retained VALUES (42)")
        monkeypatch.setattr(db, "_job_metadata", interrupt)
        with pytest.raises(KeyboardInterrupt):
            db.init_db()
        engine.dispose()
        assert "partial_upgrade" not in inspect(engine).get_table_names()
        monkeypatch.setattr(db, "_job_metadata", original)
        db.init_db()
        db.init_db()
        with engine.connect() as conn:
            assert conn.exec_driver_sql("SELECT id FROM retained").scalar_one() == 42
            assert conn.exec_driver_sql("SELECT revision FROM attesta_schema ORDER BY revision").scalars().all() == [1, 2]
    finally:
        engine.dispose()
