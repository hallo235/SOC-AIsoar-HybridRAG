"""
soar/iam/db.py
Cấu hình kết nối Cơ sở dữ liệu Quan hệ cho Hệ thống IAM (SQLAlchemy 2.0).
Hỗ trợ SQLite WAL mặc định (data/iam.db) hoặc PostgreSQL tùy cấu hình.
"""

from __future__ import annotations

import logging
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Mapping, Optional, Union

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine, event, make_url, text
from sqlalchemy.orm import Session as SQLAlchemySession, sessionmaker

from soar.iam.models import Base

logger = logging.getLogger(__name__)

DEFAULT_SQLITE_PATH = Path("data") / "iam.db"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env", override=False)


def get_database_url(environ: Optional[Mapping[str, str]] = None) -> URL:
    """Resolve PostgreSQL settings, legacy URL override, or the local SQLite fallback."""
    settings = os.environ if environ is None else environ
    explicit_url = settings.get("IAM_DATABASE_URL", "").strip()
    if explicit_url:
        url = make_url(explicit_url)
        if url.drivername in {"postgres", "postgresql"}:
            url = url.set(drivername="postgresql+psycopg")
        elif url.drivername == "postgresql+psycopg2":
            url = url.set(drivername="postgresql+psycopg")
        return url

    postgres_keys = (
        "POSTGRES_HOST",
        "POSTGRES_PORT",
        "POSTGRES_DB",
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
    )
    configured = [key for key in postgres_keys if settings.get(key)]
    if configured:
        missing = [key for key in postgres_keys if not settings.get(key)]
        if missing:
            raise RuntimeError(
                "Incomplete PostgreSQL configuration; missing: " + ", ".join(missing)
            )
        try:
            port = int(settings["POSTGRES_PORT"])
        except ValueError as exc:
            raise RuntimeError("POSTGRES_PORT must be an integer") from exc
        return URL.create(
            "postgresql+psycopg",
            username=settings["POSTGRES_USER"],
            password=settings["POSTGRES_PASSWORD"],
            host=settings["POSTGRES_HOST"],
            port=port,
            database=settings["POSTGRES_DB"],
        )

    DEFAULT_SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    abs_path = DEFAULT_SQLITE_PATH.resolve()
    return make_url(f"sqlite:///{abs_path.as_posix()}")


_DB_URL = get_database_url()
_IS_SQLITE = _DB_URL.get_backend_name() == "sqlite"

if _IS_SQLITE:
    engine = create_engine(
        _DB_URL,
        connect_args={"check_same_thread": False, "timeout": 30},
        echo=False,
    )

    # Kích hoạt WAL mode và Foreign Key Constraints cho SQLite
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
        finally:
            cursor.close()

else:
    connect_args = {"connect_timeout": 10} if _DB_URL.get_backend_name() == "postgresql" else {}
    engine = create_engine(
        _DB_URL,
        pool_size=10,
        max_overflow=20,
        pool_pre_ping=True,
        echo=False,
        connect_args=connect_args,
    )

SessionFactory = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def init_db() -> None:
    """Initialize SQLite tables or verify a migration-managed database connection."""
    if _IS_SQLITE:
        logger.info("Initializing IAM tables on SQLite.")
        Base.metadata.create_all(bind=engine)
        return

    logger.info("Checking IAM database connection; schema changes require Alembic.")
    check_database_connection()


def check_database_connection() -> dict[str, Union[str, bool]]:
    """Run a read-only connectivity probe without logging credentials."""
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
        database = (
            connection.execute(text("SELECT current_database()")).scalar_one()
            if engine.dialect.name == "postgresql"
            else engine.dialect.name
        )
    return {"connected": True, "backend": engine.dialect.name, "database": str(database)}


@contextmanager
def get_iam_db() -> Generator[SQLAlchemySession, None, None]:
    """Context manager cung cấp session SQLAlchemy an toàn với auto-commit / auto-rollback."""
    session: SQLAlchemySession = SessionFactory()
    try:
        yield session
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error("IAM session rolled back after %s", type(e).__name__)
        raise
    finally:
        session.close()
