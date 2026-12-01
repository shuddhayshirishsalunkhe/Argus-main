"""
Persistent SQLite Database Engine for Argus Code Security Shield
Stores user authentication, sessions, and complete audit history.
"""

import os
import sqlite3
import json
import uuid
import datetime
from typing import Optional, Dict, Any, List
from pathlib import Path

if os.environ.get("VERCEL"):
    DB_PATH = Path("/tmp/argus.db")
else:
    DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "argus.db"


def get_db_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_database():
    """
    Initializes database schema with users, sessions, and persistent reviews tables.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # 1. Users Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                provider TEXT NOT NULL,
                avatar TEXT DEFAULT 'SS',
                created_at TEXT NOT NULL
            )
        """)

        # 2. Sessions Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        # 3. Reviews & Audit History Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reviews (
                review_id TEXT PRIMARY KEY,
                user_id INTEGER,
                repo_name TEXT NOT NULL,
                pr_title TEXT NOT NULL,
                code_health_score INTEGER NOT NULL,
                overall_verdict TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                total_findings INTEGER NOT NULL,
                total_tests INTEGER NOT NULL,
                review_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            )
        """)

        # Check if users table needs access_token, oauth_scope, and avatar_url columns
        cursor.execute("PRAGMA table_info(users)")
        existing_cols = [row["name"] for row in cursor.fetchall()]
        if "access_token" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN access_token TEXT")
        if "oauth_scope" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN oauth_scope TEXT DEFAULT 'repo,read:user,user:email'")
        if "avatar_url" not in existing_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN avatar_url TEXT")

        # Check if reviews table needs user_email column
        cursor.execute("PRAGMA table_info(reviews)")
        existing_rev_cols = [row["name"] for row in cursor.fetchall()]
        if "user_email" not in existing_rev_cols:
            cursor.execute("ALTER TABLE reviews ADD COLUMN user_email TEXT")

        # Associate any unassigned legacy test reviews with primary creator (user 5)
        cursor.execute("UPDATE reviews SET user_id = 5, user_email = 'shuddhayshirishsalunkhe@github.user' WHERE user_id IS NULL")

        # Clean out any old mock demo users
        cursor.execute("DELETE FROM users WHERE email = 'security.engineer@argus.io'")

        conn.commit()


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
    Persists session token, GitHub access token, and avatar_url.
    """
    clean_email = email.strip().lower()
    user_name = name or clean_email.split("@")[0]
    avatar = "".join([part[0].upper() for part in user_name.split()[:2]]) if user_name else "GH"
    
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE email = ?", (clean_email,))
        row = cursor.fetchone()

        if row:
            user_id = row["id"]
            cursor.execute("""
                UPDATE users 
                SET access_token = COALESCE(?, access_token), 
                    oauth_scope = COALESCE(?, oauth_scope), 
                    avatar_url = COALESCE(?, avatar_url),
                    name = COALESCE(?, name)
                WHERE id = ?
            """, (access_token, oauth_scope, avatar_url, name, user_id))
            cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            user_data = dict(cursor.fetchone())
        else:
            now_iso = datetime.datetime.utcnow().isoformat()
            cursor.execute("""
                INSERT INTO users (email, name, role, provider, avatar, avatar_url, created_at, access_token, oauth_scope)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (clean_email, user_name, "Developer", provider, avatar, avatar_url, now_iso, access_token, oauth_scope))
            user_id = cursor.lastrowid
            user_data = {
                "id": user_id,
                "email": clean_email,
                "name": user_name,
                "role": "Developer",
                "provider": provider,
                "avatar": avatar,
                "avatar_url": avatar_url,
                "created_at": now_iso,
                "access_token": access_token,
                "oauth_scope": oauth_scope
            }

        # Create session
        token = str(uuid.uuid4())
        cursor.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)", (
            token, user_id, datetime.datetime.utcnow().isoformat()
        ))
        conn.commit()

        user_data["token"] = token
        return user_data


def get_user_by_session(token: str) -> Optional[Dict[str, Any]]:
    """
    Validates a session token and returns the corresponding user profile.
    """
    if not token:
        return None
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT u.*, s.token FROM users u
            JOIN sessions s ON u.id = s.user_id
            WHERE s.token = ?
        """, (token,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_access_token(access_token: str) -> Optional[Dict[str, Any]]:
    """
    Validates a GitHub access token against stored user records.
    """
    if not access_token:
        return None
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE access_token = ? ORDER BY id DESC LIMIT 1", (access_token,))
        row = cursor.fetchone()
        return dict(row) if row else None


def terminate_session(token: str) -> bool:
    """
    Removes the session token on logout.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        return cursor.rowcount > 0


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
    now_iso = datetime.datetime.utcnow().isoformat()
    u_id = user_id or review_dict.get("user_id")
    u_email = user_email or review_dict.get("user_email")

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO reviews (
                review_id, user_id, user_email, repo_name, pr_title, code_health_score,
                overall_verdict, risk_level, total_findings, total_tests,
                review_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            review_id, u_id, u_email, repo_name, pr_title, score,
            verdict, risk_level, len(findings), len(tests),
            json.dumps(review_dict), now_iso
        ))
        conn.commit()


def get_all_reviews(limit: int = 50) -> List[Dict[str, Any]]:
    """
    Retrieves historical security audits ordered by timestamp descending.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT review_id, repo_name, pr_title, code_health_score,
                   overall_verdict, risk_level, total_findings, total_tests, created_at
            FROM reviews
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]


def get_reviews_by_user(user_id: int, user_email: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    """
    Retrieves historical security audits exclusively for a specific authenticated user.
    Guarantees cross-tenant data privacy.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if user_email:
            cursor.execute("""
                SELECT review_id, repo_name, pr_title, code_health_score,
                       overall_verdict, risk_level, total_findings, total_tests, created_at
                FROM reviews
                WHERE user_id = ? OR user_email = ?
                ORDER BY created_at DESC
                LIMIT ?
            """, (user_id, user_email, limit))
        else:
            cursor.execute("""
                SELECT review_id, repo_name, pr_title, code_health_score,
                       overall_verdict, risk_level, total_findings, total_tests, created_at
                FROM reviews
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT ?
            """, (user_id, limit))
        return [dict(row) for row in cursor.fetchall()]


def get_review_by_id(review_id: str, user_id: Optional[int] = None, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Retrieves full serialized review data by review_id, verifying user access if user_id or user_email provided.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if user_id is not None or user_email is not None:
            cursor.execute("""
                SELECT review_json FROM reviews 
                WHERE review_id = ? AND (user_id = ? OR (user_email IS NOT NULL AND user_email = ?))
            """, (review_id, user_id, user_email))
        else:
            cursor.execute("SELECT review_json FROM reviews WHERE review_id = ?", (review_id,))
        row = cursor.fetchone()
        if row and row["review_json"]:
            return json.loads(row["review_json"])
        return None


def clear_reviews_by_user(user_id: int, user_email: Optional[str] = None):
    """
    Clears saved audit records exclusively for the specified authenticated user.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if user_email:
            cursor.execute("DELETE FROM reviews WHERE user_id = ? OR user_email = ?", (user_id, user_email))
        else:
            cursor.execute("DELETE FROM reviews WHERE user_id = ?", (user_id,))
        conn.commit()


def clear_all_reviews():
    """
    Clears all saved audit records globally (administrative/test only).
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM reviews")
        conn.commit()


def get_active_github_access_token(session_token: Optional[str] = None) -> Optional[str]:
    """
    Retrieves the most relevant active GitHub OAuth/PAT token:
    1. By active session token (if valid and has access_token)
    2. Fallback to latest authenticated user who has an access_token stored
    3. Fallback to environment variable GITHUB_TOKEN
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if session_token:
            cursor.execute("""
                SELECT u.access_token FROM users u
                JOIN sessions s ON u.id = s.user_id
                WHERE s.token = ? AND u.access_token IS NOT NULL AND u.access_token != ''
            """, (session_token,))
            row = cursor.fetchone()
            if row and row["access_token"]:
                return row["access_token"]

        cursor.execute("""
            SELECT access_token FROM users
            WHERE access_token IS NOT NULL AND access_token != ''
            ORDER BY id DESC LIMIT 1
        """)
        row = cursor.fetchone()
        if row and row["access_token"]:
            return row["access_token"]

    return os.getenv("GITHUB_TOKEN") or None


def resolve_authenticated_user(request: Any = None, authorization: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Identifies the authenticated Google or GitHub user from Authorization header
    or session/github_token HTTP cookies.
    """
    token = None
    if authorization:
        raw_auth = authorization.replace("Bearer ", "").strip()
        if raw_auth:
            token = raw_auth
    if not token and request is not None:
        token = request.cookies.get("session_token")
    if not token and request is not None:
        token = request.cookies.get("github_token")

    if not token:
        return None

    user = get_user_by_session(token)
    if user:
        return user
    return get_user_by_access_token(token)


# Auto-initialize database on import
init_database()
