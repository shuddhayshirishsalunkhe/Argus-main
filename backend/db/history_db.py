"""
Vercel-Ready SQLAlchemy Persistence Layer for Argus User History.
Tracks per-account activity for both the Text-to-SQL Engine and Agentic Code Reviewer.
Uses DATABASE_URL environment variable (defaulting to sqlite:///./argus_history.db).
"""

import os
import json
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    DateTime,
    JSON,
    desc,
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session

Base = declarative_base()


class ToolType(str, Enum):
    TEXT_TO_SQL = "text_to_sql"
    CODE_REVIEWER = "code_reviewer"


class UserHistory(Base):
    """Account-scoped persistent history record for Argus tools."""

    __tablename__ = "user_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(255), index=True, nullable=False)
    tool_type = Column(String(50), index=True, nullable=False)
    title = Column(String(500), nullable=False)
    input_payload = Column(JSON, nullable=False, default=dict)
    output_payload = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_dict(self) -> Dict[str, Any]:
        ts = self.created_at
        if ts and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return {
            "id": self.id,
            "user_id": self.user_id,
            "tool_type": self.tool_type,
            "title": self.title,
            "input_payload": self.input_payload or {},
            "output_payload": self.output_payload or {},
            "created_at": ts.isoformat() if ts else None,
        }


def _normalize_database_url(raw_url: Optional[str] = None) -> str:
    default_sqlite = (
        "sqlite:////tmp/argus_history.db"
        if os.environ.get("VERCEL")
        else "sqlite:///./argus_history.db"
    )
    url = (raw_url or os.getenv("DATABASE_URL") or default_sqlite).strip()
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _build_engine_and_sessionmaker(database_url: Optional[str] = None):
    url = _normalize_database_url(database_url)
    if url.startswith("sqlite"):
        eng = create_engine(url, connect_args={"check_same_thread": False})
    else:
        eng = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(bind=eng)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    return eng, session_factory


engine, SessionLocal = _build_engine_and_sessionmaker()


def reconfigure_history_engine(database_url: str) -> None:
    """Reconfigures the SQLAlchemy engine (useful for isolated tests)."""
    global engine, SessionLocal
    try:
        engine.dispose()
    except Exception:
        pass
    engine, SessionLocal = _build_engine_and_sessionmaker(database_url)


def init_history_db() -> None:
    """Ensures the user_history table exists."""
    Base.metadata.create_all(bind=engine)


def resolve_history_user_id(user: Dict[str, Any]) -> str:
    """Derives a canonical, account-specific string user_id from Google/GitHub session data."""
    email = (user.get("email") or "").strip().lower()
    if email:
        return email
    uid = user.get("id")
    if uid is not None:
        return str(uid)
    raise ValueError("Authenticated user lacks a valid identifier.")


def save_history_item(
    user_id: str,
    tool_type: str,
    title: str,
    input_payload: Dict[str, Any],
    output_payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Persists a new history record bound strictly to user_id."""
    if not user_id or not str(user_id).strip():
        raise ValueError("user_id is required to save history.")

    normalized_tool = ToolType(tool_type).value
    clean_title = (title or "Untitled Activity").strip()[:500]

    db: Session = SessionLocal()
    try:
        record = UserHistory(
            user_id=str(user_id).strip().lower(),
            tool_type=normalized_tool,
            title=clean_title,
            input_payload=input_payload or {},
            output_payload=output_payload or {},
            created_at=datetime.now(timezone.utc),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record.to_dict()
    finally:
        db.close()


def get_user_history(
    user_id: str,
    tool_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """
    Retrieves history items strictly filtered by user_id.
    Supports optional tool_type ('text_to_sql' | 'code_reviewer') and keyword filtering.
    """
    clean_uid = str(user_id).strip().lower()
    db: Session = SessionLocal()
    try:
        query = db.query(UserHistory).filter(UserHistory.user_id == clean_uid)

        if tool_type and tool_type.lower() not in ("all", ""):
            normalized_tool = ToolType(tool_type).value
            query = query.filter(UserHistory.tool_type == normalized_tool)

        records = query.order_by(desc(UserHistory.created_at), desc(UserHistory.id)).limit(limit).all()
        items = [rec.to_dict() for rec in records]

        if search and search.strip():
            q = search.strip().lower()
            filtered: List[Dict[str, Any]] = []
            for item in items:
                haystack = " ".join([
                    str(item.get("title", "")),
                    json.dumps(item.get("input_payload", {}), default=str),
                    json.dumps(item.get("output_payload", {}), default=str),
                ]).lower()
                if q in haystack:
                    filtered.append(item)
            return filtered

        return items
    finally:
        db.close()


def get_history_item_by_id(entry_id: int, user_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a single history record only if owned by user_id."""
    clean_uid = str(user_id).strip().lower()
    db: Session = SessionLocal()
    try:
        rec = (
            db.query(UserHistory)
            .filter(UserHistory.id == entry_id, UserHistory.user_id == clean_uid)
            .first()
        )
        return rec.to_dict() if rec else None
    finally:
        db.close()


def delete_history_item(entry_id: int, user_id: str) -> bool:
    """
    Deletes a single history entry ONLY after verifying user_id ownership.
    Returns True if deleted, False if not found or owned by another user.
    """
    clean_uid = str(user_id).strip().lower()
    db: Session = SessionLocal()
    try:
        rec = (
            db.query(UserHistory)
            .filter(UserHistory.id == entry_id, UserHistory.user_id == clean_uid)
            .first()
        )
        if not rec:
            return False
        db.delete(rec)
        db.commit()
        return True
    finally:
        db.close()
