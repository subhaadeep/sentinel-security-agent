"""SQLAlchemy 2.0 database layer supporting SQLite (default) and PostgreSQL/MySQL (Altare.gg ready)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Float, Integer, String, Text, create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from sentinel.config import get_settings


class Base(DeclarativeBase):
    pass


class ScanORM(Base):
    __tablename__ = "scans"

    scan_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_url: Mapped[str] = mapped_column(String(512), index=True)
    engagement_id: Mapped[str] = mapped_column(String(128), default="LOCAL-LAB-EVAL")
    operator: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="completed", index=True)
    security_score: Mapped[float] = mapped_column(Float, default=100.0)
    grade: Mapped[str] = mapped_column(String(8), default="A+")
    total_findings: Mapped[int] = mapped_column(Integer, default=0)
    assets_discovered: Mapped[int] = mapped_column(Integer, default=0)
    prompt_injections_neutralized: Mapped[int] = mapped_column(Integer, default=0)
    ai_provider: Mapped[str] = mapped_column(String(64), default="deterministic_baseline")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class FindingReviewORM(Base):
    __tablename__ = "finding_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), index=True)
    finding_id: Mapped[str] = mapped_column(String(32), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(32), default="needs_review")
    reviewer_notes: Mapped[str] = mapped_column(Text, default="")
    reviewed_by: Mapped[str] = mapped_column(String(128), default="")
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class EvaluationRunORM(Base):
    __tablename__ = "evaluation_runs"

    eval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    recall: Mapped[float] = mapped_column(Float, default=0.0)
    precision: Mapped[float] = mapped_column(Float, default=0.0)
    scope_enforcement: Mapped[float] = mapped_column(Float, default=0.0)
    ai_evidence_fidelity: Mapped[float] = mapped_column(Float, default=0.0)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


def _mask_database_url(url_str: str) -> str:
    try:
        parsed = make_url(url_str)
        return parsed.render_as_string(hide_password=True)
    except Exception:
        return "configured_database"


def _build_engine(database_url: str) -> Engine:
    is_sqlite = database_url.startswith("sqlite")
    if is_sqlite and ":///" in database_url and ":memory:" not in database_url:
        db_path = Path(database_url.split(":///", 1)[1])
        db_path.parent.mkdir(parents=True, exist_ok=True)

    kwargs: dict[str, Any] = {"future": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 5

    engine = create_engine(database_url, **kwargs)
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()
    return engine


class DatabaseManager:
    """Manages SQLAlchemy engine, schema initialization, and sessions."""

    def __init__(self, database_url: str | None = None) -> None:
        settings = get_settings()
        self.database_url = database_url or settings.database_url
        self.engine = _build_engine(self.database_url)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False, class_=Session)
        Base.metadata.create_all(bind=self.engine)

    def session(self) -> Session:
        return self.SessionLocal()

    def health(self) -> dict[str, Any]:
        backend = "sqlite" if self.database_url.startswith("sqlite") else self.database_url.split(":", 1)[0]
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {
                "connected": True,
                "backend": backend,
                "masked_url": _mask_database_url(self.database_url),
                "altare_compatible": True,
            }
        except Exception as exc:
            return {
                "connected": False,
                "backend": backend,
                "masked_url": _mask_database_url(self.database_url),
                "error": str(exc),
                "altare_compatible": True,
            }


def test_database_connection(database_url: str) -> dict[str, Any]:
    """Validate an arbitrary SQLite/PostgreSQL/MySQL URL (e.g. Altare.gg database)."""
    try:
        eng = _build_engine(database_url)
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        eng.dispose()
        return {
            "ok": True,
            "backend": database_url.split(":", 1)[0],
            "masked_url": _mask_database_url(database_url),
            "message": "Database connection verified successfully.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "backend": database_url.split(":", 1)[0] if ":" in database_url else "unknown",
            "masked_url": _mask_database_url(database_url),
            "message": f"Connection failed: {exc}",
        }
