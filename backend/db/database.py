"""
Persistent Auth & Review Database Layer for Argus Code Security Shield.
Supports PostgreSQL via DATABASE_URL (SQLAlchemy + psycopg) for Vercel/production,
falling back to SQLite (/tmp/argus.db on Vercel or ./data/argus.db locally),
plus stateless HMAC-SHA256 signed session tokens for cold-start resilience.
"""

import os
import hmac
import json
import uuid
import base64
import hashlib
import sqlite3
import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Text,
    ForeignKey,
    text,
    desc,
    or_,
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session

if os.environ.get("VERCEL"):
    DB_PATH = Path("/tmp/argus.db")
else:
    DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "argus.db"

SIGNED_SESSION_COOKIE_NAME = "argus_signed_session"
_TOKEN_PREFIX = "argus1."
_REVOKED_TOKENS: set[str] = set()

Base = declarative_base()


class AuthUser(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    role = Column(String(100), nullable=False, default="Developer")
    provider = Column(String(50), nullable=False, default="GitHub")
    avatar = Column(String(20), default="SS")
    avatar_url = Column(Text, nullable=True)
    created_at = Column(String(64), nullable=False)
    access_token = Column(Text, nullable=True)
    oauth_scope = Column(String(255), default="repo,read:user,user:email")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "provider": self.provider,
            "avatar": self.avatar,
            "avatar_url": self.avatar_url,
            "created_at": self.created_at,
            "access_token": self.access_token,
            "oauth_scope": self.oauth_scope,
        }


class AuthSession(Base):
    __tablename__ = "sessions"

    token = Column(Text, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(String(64), nullable=False)


class AuthReview(Base):
    __tablename__ = "reviews"

    review_id = Column(String(128), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email = Column(String(255), nullable=True, index=True)
    repo_name = Column(String(500), nullable=False)
    pr_title = Column(String(500), nullable=False)
    code_health_score = Column(Integer, nullable=False)
    overall_verdict = Column(String(100), nullable=False)
    risk_level = Column(String(50), nullable=False)
    total_findings = Column(Integer, nullable=False)
    total_tests = Column(Integer, nullable=False)
    review_json = Column(Text, nullable=False)
    created_at = Column(String(64), nullable=False)

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "review_id": self.review_id,
            "repo_name": self.repo_name,
            "pr_title": self.pr_title,
            "code_health_score": self.code_health_score,
            "overall_verdict": self.overall_verdict,
            "risk_level": self.risk_level,
            "total_findings": self.total_findings,
            "total_tests": self.total_tests,
            "created_at": self.created_at,
        }


def _normalize_auth_database_url(raw_url: Optional[str] = None) -> str:
    env_url = (raw_url if raw_url is not None else os.getenv("DATABASE_URL", "")).strip()
    if env_url:
        if env_url.startswith("postgres://"):
            return "postgresql+psycopg://" + env_url[len("postgres://"):]
        if env_url.startswith("postgresql://"):
            return "postgresql+psycopg://" + env_url[len("postgresql://"):]
        return env_url

    if os.environ.get("VERCEL"):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        return "sqlite:////tmp/argus.db"

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{DB_PATH.as_posix()}"


def _build_engine_and_sessionmaker(database_url: Optional[str] = None):
    url = _normalize_auth_database_url(database_url)
    if url.startswith("sqlite"):
        eng = create_engine(url, connect_args={"check_same_thread": False})
    else:
        eng = create_engine(url, pool_pre_ping=True)
    return url, eng, sessionmaker(autocommit=False, autoflush=False, bind=eng)


_ACTIVE_DB_URL, engine, SessionLocal = _build_engine_and_sessionmaker()


def is_postgres_auth_backend() -> bool:
    return not _ACTIVE_DB_URL.startswith("sqlite")


def reconfigure_auth_engine(database_url: Optional[str] = None) -> None:
    """Reconfigures the auth/review SQLAlchemy engine and initializes tables."""
    global _ACTIVE_DB_URL, engine, SessionLocal
    try:
        engine.dispose()
    except Exception:
        pass
    _ACTIVE_DB_URL, engine, SessionLocal = _build_engine_and_sessionmaker(database_url)
    init_database()


def get_db_connection() -> sqlite3.Connection:
    """
    Returns a SQLite DB-API connection for legacy/test SQLite inspection when SQLite is active.
    """
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_database():
    """
    Initializes database schema (PostgreSQL via DATABASE_URL or SQLite fallback)
    with users, sessions, and persistent reviews tables.
    """
    Base.metadata.create_all(bind=engine)

    # Apply lightweight additive column migrations on existing SQLite DBs
    if not is_postgres_auth_backend():
        with engine.begin() as conn:
            user_cols = [r[1] for r in conn.execute(text("PRAGMA table_info(users)")).fetchall()]
            if "access_token" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN access_token TEXT"))
            if "oauth_scope" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN oauth_scope TEXT DEFAULT 'repo,read:user,user:email'"))
            if "avatar_url" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN avatar_url TEXT"))

            rev_cols = [r[1] for r in conn.execute(text("PRAGMA table_info(reviews)")).fetchall()]
            if "user_email" not in rev_cols:
                conn.execute(text("ALTER TABLE reviews ADD COLUMN user_email TEXT"))

            has_user_5 = conn.execute(text("SELECT 1 FROM users WHERE id = 5")).fetchone()
            if has_user_5:
                conn.execute(
                    text("UPDATE reviews SET user_id = 5, user_email = 'shuddhayshirishsalunkhe@github.user' WHERE user_id IS NULL")
                )

    with engine.begin() as conn:
        conn.execute(text("DELETE FROM users WHERE email = 'security.engineer@argus.io'"))


# ==================== STATELESS HMAC SESSION TOKENS ====================

def _get_session_signing_secret() -> bytes:
    """
    Returns SESSION_SECRET bytes for HMAC-SHA256 stateless session signing,
    or a deterministic fallback derived from stable app configuration so
    serverless instances agree without extra setup.
    """
    explicit = os.getenv("SESSION_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    seed = "|".join([
        "argus-stateless-session-v1",
        os.getenv("GOOGLE_CLIENT_SECRET", ""),
        os.getenv("GITHUB_CLIENT_SECRET", ""),
        "argus-default-hmac-key",
    ])
    return hashlib.sha256(seed.encode("utf-8")).digest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def create_signed_session_token(user_data: Dict[str, Any], ttl_seconds: int = 30 * 24 * 3600) -> str:
    """Creates a URL-safe, HMAC-SHA256 signed stateless session token."""
    now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    payload = {
        "uid": user_data.get("id"),
        "email": (user_data.get("email") or "").strip().lower(),
        "name": user_data.get("name") or "",
        "provider": user_data.get("provider") or "GitHub",
        "avatar": user_data.get("avatar") or "AR",
        "avatar_url": user_data.get("avatar_url") or "",
        "role": user_data.get("role") or "Developer",
        "iat": now_ts,
        "exp": now_ts + ttl_seconds,
        "jti": uuid.uuid4().hex[:12],
    }
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_get_session_signing_secret(), encoded_payload.encode("ascii"), hashlib.sha256).digest()
    return f"{_TOKEN_PREFIX}{encoded_payload}.{_b64url_encode(sig)}"


def verify_signed_session_token(token: str) -> Optional[Dict[str, Any]]:
    """Verifies an HMAC-SHA256 signed session token and returns user claims if valid."""
    if not token or not token.startswith(_TOKEN_PREFIX) or token in _REVOKED_TOKENS:
        return None
    try:
        body = token[len(_TOKEN_PREFIX):]
        encoded_payload, encoded_sig = body.split(".", 1)
        expected_sig = hmac.new(
            _get_session_signing_secret(),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(encoded_sig)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None

        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        if exp and now_ts > exp:
            return None

        email = (payload.get("email") or "").strip().lower()
        if not email:
            return None

        return {
            "id": payload.get("uid"),
            "email": email,
            "name": payload.get("name") or email.split("@")[0],
            "role": payload.get("role") or "Developer",
            "provider": payload.get("provider") or "GitHub",
            "avatar": payload.get("avatar") or "AR",
            "avatar_url": payload.get("avatar_url") or "",
            "token": token,
            "stateless": True,
        }
    except Exception:
        return None


# ==================== AUTHENTICATION REPOSITORIES ====================

def authenticate_or_create_user(
    email: str,
    name: Optional[str] = None,
    provider: str = "GitHub",
    access_token: Optional[str] = None,
    oauth_scope: str = "repo,read:user,user:email",
    avatar_url: Optional[str] = None
) -> Dict[str, Any]:
    """
    Authenticates a user from verified OAuth provider data.
    Persists user & session token to DB and issues an HMAC-signed token for serverless resilience.
    """
    clean_email = email.strip().lower()
    user_name = name or clean_email.split("@")[0]
    avatar = "".join([part[0].upper() for part in user_name.split()[:2]]) if user_name else "GH"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    db: Session = SessionLocal()
    try:
        user_obj = db.query(AuthUser).filter(AuthUser.email == clean_email).first()
        if user_obj:
            if access_token is not None:
                user_obj.access_token = access_token
            if oauth_scope is not None:
                user_obj.oauth_scope = oauth_scope
            if avatar_url:
                user_obj.avatar_url = avatar_url
            if name:
                user_obj.name = name
            db.flush()
        else:
            user_obj = AuthUser(
                email=clean_email,
                name=user_name,
                role="Developer",
                provider=provider,
                avatar=avatar,
                avatar_url=avatar_url,
                created_at=now_iso,
                access_token=access_token,
                oauth_scope=oauth_scope,
            )
            db.add(user_obj)
            db.flush()

        user_data = user_obj.to_dict()
        # Use signed session token when DATABASE_URL is unset so cold-start instances stay authenticated,
        # and store in sessions table cleanly for DB-backed lookups too.
        token = create_signed_session_token(user_data) if not os.getenv("DATABASE_URL", "").strip() else str(uuid.uuid4())
        db.add(AuthSession(token=token, user_id=user_obj.id, created_at=now_iso))
        db.commit()

        user_data["token"] = token
        return user_data
    finally:
        db.close()


def get_user_by_session(token: str) -> Optional[Dict[str, Any]]:
    """
    Validates a session token against PostgreSQL/SQLite first, with stateless
    HMAC verification fallback when the ephemeral DB does not contain the token.
    """
    if not token or token in _REVOKED_TOKENS:
        return None
    db: Session = SessionLocal()
    try:
        row = (
            db.query(AuthUser, AuthSession.token)
            .join(AuthSession, AuthUser.id == AuthSession.user_id)
            .filter(AuthSession.token == token)
            .first()
        )
        if row:
            user_obj, sess_token = row
            data = user_obj.to_dict()
            data["token"] = sess_token
            return data
    finally:
        db.close()

    # Serverless cold-start fallback: verify stateless HMAC token if valid
    return verify_signed_session_token(token)


def get_user_by_access_token(access_token: str) -> Optional[Dict[str, Any]]:
    """
    Validates a GitHub access token against stored user records.
    """
    if not access_token:
        return None
    db: Session = SessionLocal()
    try:
        user_obj = (
            db.query(AuthUser)
            .filter(AuthUser.access_token == access_token)
            .order_by(desc(AuthUser.id))
            .first()
        )
        return user_obj.to_dict() if user_obj else None
    finally:
        db.close()


def terminate_session(token: str) -> bool:
    """
    Removes the session token on logout and revokes any stateless token copy.
    """
    if token:
        _REVOKED_TOKENS.add(token)
    db: Session = SessionLocal()
    try:
        deleted = db.query(AuthSession).filter(AuthSession.token == token).delete()
        db.commit()
        return deleted > 0
    finally:
        db.close()


# ==================== REVIEWS & AUDIT HISTORY REPOSITORIES ====================

def save_review_record(
    review_dict: Dict[str, Any],
    user_id: Optional[int] = None,
    user_email: Optional[str] = None
):
    """
    Persists a completed code security audit to the database, bound to the authenticated user.
    """
    review_id = review_dict.get("review_id", str(uuid.uuid4())[:8])
    repo_name = review_dict.get("repo_name", "custom-project")
    pr_title = review_dict.get("pr_title", "Security Code Audit")
    score = review_dict.get("code_health_score", 100)
    verdict = review_dict.get("overall_verdict", "APPROVE")
    risk_level = review_dict.get("risk_level", "LOW")
    findings = review_dict.get("findings", [])
    tests = review_dict.get("generated_tests", [])
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    u_id = user_id or review_dict.get("user_id")
    u_email = user_email or review_dict.get("user_email")

    db: Session = SessionLocal()
    try:
        existing = db.query(AuthReview).filter(AuthReview.review_id == review_id).first()
        if existing:
            existing.user_id = u_id
            existing.user_email = u_email
            existing.repo_name = repo_name
            existing.pr_title = pr_title
            existing.code_health_score = score
            existing.overall_verdict = verdict
            existing.risk_level = risk_level
            existing.total_findings = len(findings)
            existing.total_tests = len(tests)
            existing.review_json = json.dumps(review_dict)
            existing.created_at = now_iso
        else:
            db.add(AuthReview(
                review_id=review_id,
                user_id=u_id,
                user_email=u_email,
                repo_name=repo_name,
                pr_title=pr_title,
                code_health_score=score,
                overall_verdict=verdict,
                risk_level=risk_level,
                total_findings=len(findings),
                total_tests=len(tests),
                review_json=json.dumps(review_dict),
                created_at=now_iso,
            ))
        db.commit()
    finally:
        db.close()


def get_all_reviews(limit: int = 50) -> List[Dict[str, Any]]:
    """
    Retrieves historical security audits ordered by timestamp descending.
    """
    db: Session = SessionLocal()
    try:
        rows = db.query(AuthReview).order_by(desc(AuthReview.created_at)).limit(limit).all()
        return [r.to_summary_dict() for r in rows]
    finally:
        db.close()


def get_reviews_by_user(user_id: int, user_email: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    """
    Retrieves historical security audits exclusively for a specific authenticated user.
    Guarantees cross-tenant data privacy.
    """
    db: Session = SessionLocal()
    try:
        query = db.query(AuthReview)
        if user_email:
            query = query.filter(or_(AuthReview.user_id == user_id, AuthReview.user_email == user_email))
        else:
            query = query.filter(AuthReview.user_id == user_id)
        rows = query.order_by(desc(AuthReview.created_at)).limit(limit).all()
        return [r.to_summary_dict() for r in rows]
    finally:
        db.close()


def get_review_by_id(review_id: str, user_id: Optional[int] = None, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Retrieves full serialized review data by review_id, verifying user access if user_id or user_email provided.
    """
    db: Session = SessionLocal()
    try:
        query = db.query(AuthReview).filter(AuthReview.review_id == review_id)
        if user_id is not None or user_email is not None:
            conditions = []
            if user_id is not None:
                conditions.append(AuthReview.user_id == user_id)
            if user_email is not None:
                conditions.append(AuthReview.user_email == user_email)
            query = query.filter(or_(*conditions))
        row = query.first()
        if row and row.review_json:
            return json.loads(row.review_json)
        return None
    finally:
        db.close()


def clear_reviews_by_user(user_id: int, user_email: Optional[str] = None):
    """
    Clears saved audit records exclusively for the specified authenticated user.
    """
    db: Session = SessionLocal()
    try:
        query = db.query(AuthReview)
        if user_email:
            query = query.filter(or_(AuthReview.user_id == user_id, AuthReview.user_email == user_email))
        else:
            query = query.filter(AuthReview.user_id == user_id)
        query.delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def clear_all_reviews():
    """
    Clears all saved audit records globally (administrative/test only).
    """
    db: Session = SessionLocal()
    try:
        db.query(AuthReview).delete()
        db.commit()
    finally:
        db.close()


def get_active_github_access_token(session_token: Optional[str] = None) -> Optional[str]:
    """
    Retrieves the most relevant active GitHub OAuth/PAT token:
    1. By active session token (if valid and has access_token)
    2. Fallback to latest authenticated user who has an access_token stored
    3. Fallback to environment variable GITHUB_TOKEN
    """
    db: Session = SessionLocal()
    try:
        if session_token:
            row = (
                db.query(AuthUser.access_token)
                .join(AuthSession, AuthUser.id == AuthSession.user_id)
                .filter(
                    AuthSession.token == session_token,
                    AuthUser.access_token.isnot(None),
                    AuthUser.access_token != "",
                )
                .first()
            )
            if row and row[0]:
                return row[0]

        latest = (
            db.query(AuthUser.access_token)
            .filter(AuthUser.access_token.isnot(None), AuthUser.access_token != "")
            .order_by(desc(AuthUser.id))
            .first()
        )
        if latest and latest[0]:
            return latest[0]
    finally:
        db.close()

    return os.getenv("GITHUB_TOKEN") or None


def resolve_authenticated_user(request: Any = None, authorization: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Identifies the authenticated Google or GitHub user from Authorization header,
    session/signed_session/github_token HTTP cookies, with stateless HMAC fallback.
    """
    token = None
    if authorization:
        raw_auth = authorization.replace("Bearer ", "").strip()
        if raw_auth:
            token = raw_auth

    signed_cookie = None
    github_cookie = None
    if request is not None:
        signed_cookie = request.cookies.get(SIGNED_SESSION_COOKIE_NAME)
        github_cookie = request.cookies.get("github_token")
        if not token:
            token = request.cookies.get("session_token") or signed_cookie or github_cookie

    if token:
        user = get_user_by_session(token)
        if user:
            return user
        user = get_user_by_access_token(token)
        if user:
            return user

    if signed_cookie and signed_cookie != token:
        user = verify_signed_session_token(signed_cookie)
        if user:
            return user

    if github_cookie and github_cookie != token:
        return get_user_by_access_token(github_cookie)

    return None


# Auto-initialize database on import
init_database()
