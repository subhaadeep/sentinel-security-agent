"""SQLAlchemy 2.0 database layer supporting SQLite (default) and PostgreSQL/MySQL (Altare.gg ready)."""

from __future__ import annotations

import ipaddress
import os
import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, Float, Integer, String, Text, create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import NullPool

from sentinel.config import PROJECT_ROOT, get_settings

_ALLOWED_DB_SCHEMES = frozenset({"postgresql", "postgres", "sqlite"})
_ALWAYS_BLOCKED_DB_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("ff00::/8"),
)
_PRIVATE_DB_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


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


def _validate_probe_database_url(database_url: str) -> tuple[bool, str, str]:
    """Strictly validate a user-supplied DB probe URL against scheme and SSRF rules.

    Returns (allowed, base_scheme, error_reason).
    """
    try:
        parsed = make_url(database_url.strip())
    except Exception:
        return False, "unknown", "Invalid database URL syntax."

    raw_scheme = (parsed.drivername or "").lower()
    base_scheme = raw_scheme.split("+", 1)[0]
    if base_scheme not in _ALLOWED_DB_SCHEMES:
        return (
            False,
            base_scheme or "unknown",
            f"Unsupported database scheme '{raw_scheme}'. Allowed schemes: postgresql, postgres, sqlite.",
        )

    is_serverless = bool(os.environ.get("VERCEL"))
    allow_private = os.environ.get("SENTINEL_ALLOW_PRIVATE_DB_PROBE", "").lower() in ("1", "true", "yes")

    if base_scheme == "sqlite":
        db_name = (parsed.database or "").strip()
        if db_name in ("", ":memory:"):
            return True, base_scheme, ""
        resolved = Path(db_name).expanduser().resolve()
        if is_serverless:
            allowed_roots = (Path(tempfile.gettempdir()).resolve(), PROJECT_ROOT.resolve())
            if not any(resolved.is_relative_to(root) for root in allowed_roots):
                return (
                    False,
                    base_scheme,
                    "Arbitrary SQLite filesystem paths outside /tmp or project directory are disabled on serverless deployments.",
                )
        return True, base_scheme, ""

    host = (parsed.host or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return False, base_scheme, "Database URL is missing a valid hostname."

    if host in ("localhost", "localhost.localdomain") and is_serverless and not allow_private:
        return False, base_scheme, "Loopback database probes are disabled on serverless deployments."

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_unspecified:
            return f"Unspecified database host IP blocked: {ip_obj}"
        for net in _ALWAYS_BLOCKED_DB_NETWORKS:
            if ip_obj in net:
                return f"Unsafe/metadata/reserved database host IP blocked: {ip_obj}"
        if is_serverless and not allow_private:
            if ip_obj.is_loopback:
                return f"Loopback database host IP blocked on serverless: {ip_obj}"
            for net in _PRIVATE_DB_NETWORKS:
                if ip_obj in net:
                    return f"Private network database host IP blocked on serverless: {ip_obj}"
        return None

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError):
            infos = []
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            addr_str = str(sockaddr[0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            err = _check_ip(resolved_ip)
            if err:
                return False, base_scheme, err
        return True, base_scheme, ""

    err = _check_ip(literal_ip)
    if err:
        return False, base_scheme, err
    return True, base_scheme, ""


def _build_engine(
    database_url: str,
    *,
    use_null_pool: bool = False,
    create_parents: bool = True,
) -> Engine:
    is_sqlite = database_url.startswith("sqlite")
    if create_parents and is_sqlite and ":///" in database_url and ":memory:" not in database_url:
        db_path = Path(database_url.split(":///", 1)[1])
        db_path.parent.mkdir(parents=True, exist_ok=True)

    kwargs: dict[str, Any] = {"future": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
        if use_null_pool:
            kwargs["poolclass"] = NullPool
    elif use_null_pool:
        kwargs["poolclass"] = NullPool
        kwargs["pool_pre_ping"] = True
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 5

    engine = create_engine(database_url, **kwargs)
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA busy_timeout=5000;")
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
    """Validate a PostgreSQL/SQLite URL safely using NullPool and SSRF/path guards."""
    allowed, backend, reason = _validate_probe_database_url(database_url)
    if not allowed:
        return {
            "ok": False,
            "backend": backend,
            "masked_url": _mask_database_url(database_url),
            "message": f"Connection blocked: {reason}",
        }

    eng: Engine | None = None
    try:
        eng = _build_engine(database_url, use_null_pool=True, create_parents=False)
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "ok": True,
            "backend": backend,
            "masked_url": _mask_database_url(database_url),
            "message": "Database connection verified successfully.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "backend": backend,
            "masked_url": _mask_database_url(database_url),
            "message": f"Connection failed: {exc}",
        }
    finally:
        if eng is not None:
            eng.dispose()
