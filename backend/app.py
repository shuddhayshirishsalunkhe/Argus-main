import os
import uuid
import json
import asyncio
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse, RedirectResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from backend import config
from backend.agent.orchestrator import ReviewOrchestrator
from backend.agent.llm_client import LLMClient
from backend.agent.github_client import GitHubClient, GitHubAccessDeniedError
from backend.agent.state import AgentReviewState, GroundTruthComparison
from backend.benchmark.dataset import HISTORICAL_BENCHMARKS
from backend.benchmark.runner import BenchmarkRunner
from backend.db import database, history_db
from backend.agent.analyzer.repository_analyzer import repository_analyzer

ROOT_TEMPLATES_DIR = config.BASE_DIR / "templates"
templates = Jinja2Templates(directory=str(ROOT_TEMPLATES_DIR))

app = FastAPI(
    title="Argus: Repository-Aware Sentinel API",
    description="Deterministic whole-repo security & architecture analysis mapping cross-file blast radiuses without third-party API exposure.",
    version="2.2.0"
)

# Enable CORS for external access / frontend development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage cache
REVIEWS_CACHE: Dict[str, AgentReviewState] = {}
BENCHMARK_CACHE: Optional[Dict[str, Any]] = None

# Initialize default services
orchestrator = ReviewOrchestrator()
benchmark_runner = BenchmarkRunner(orchestrator)
github_client = GitHubClient()


def format_raw_code_as_diff(raw_code: str, file_name: str = "main.py") -> str:
    """
    Intelligently converts any raw code snippet into a standardized unified diff,
    enabling deep line-by-line security auditing across any language.
    """
    clean_code = (raw_code or "").strip()
    if clean_code.startswith("diff --git"):
        return clean_code

    lines = clean_code.splitlines()
    num_lines = max(1, len(lines))
    diff_lines = [
        f"diff --git a/{file_name} b/{file_name}",
        f"new file mode 100644",
        f"--- /dev/null",
        f"+++ b/{file_name}",
        f"@@ -0,0 +1,{num_lines} @@",
    ]
    for line in lines:
        diff_lines.append(f"+{line}")
    return "\n".join(diff_lines)


class ReviewRequest(BaseModel):
    github_url: Optional[str] = None
    diff_text: Optional[str] = None
    raw_code: Optional[str] = None
    code: Optional[str] = None
    file_name: Optional[str] = None
    file_path: Optional[str] = None
    repo_name: str = "custom-project"
    pr_title: str = "Security Code Audit"
    pr_description: str = ""
    benchmark_id: Optional[str] = None
    api_key: Optional[str] = None


class GitHubFetchRequest(BaseModel):
    github_url: str


class LoginRequest(BaseModel):
    email: str = "security.engineer@argus.io"
    password: Optional[str] = None
    provider: str = "GitHub"
    name: Optional[str] = None
    access_token: Optional[str] = None


class GitHubOAuthCallbackRequest(BaseModel):
    code: str
    client_id: Optional[str] = None
    client_secret: Optional[str] = None


def get_user_github_token(authorization: Optional[str] = None, request: Optional[Request] = None) -> Optional[str]:
    session_token = authorization.replace("Bearer ", "").strip() if authorization else None
    if not session_token and request:
        session_token = request.cookies.get("session_token")
        if not session_token:
            gh_cookie = request.cookies.get("github_token")
            if gh_cookie:
                return gh_cookie
    return database.get_active_github_access_token(session_token)


def get_authenticated_user(request: Optional[Request] = None, authorization: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Identifies the authenticated user from session token or GitHub token in
    Authorization header or HTTP cookies.
    """
    return database.resolve_authenticated_user(request=request, authorization=authorization)


def _save_code_review_to_user_history(
    user: Optional[Dict[str, Any]],
    req: ReviewRequest,
    repo: str,
    title: str,
    review_payload: Dict[str, Any],
) -> None:
    """Persists completed Agentic Code Reviewer report to UserHistory if signed in."""
    if not user:
        return
    try:
        uid = history_db.resolve_history_user_id(user)
        target_label = title if title and title != "Security Code Audit" else (req.file_path or req.file_name or repo)
        history_title = f"{repo} — {target_label}" if repo and repo != "custom-project" else target_label
        snippet = (req.raw_code or req.code or "").strip()
        history_db.save_history_item(
            user_id=uid,
            tool_type=history_db.ToolType.CODE_REVIEWER.value,
            title=history_title or "Security Code Audit",
            input_payload={
                "github_url": req.github_url,
                "repo_name": repo,
                "pr_title": title,
                "file_name": req.file_path or req.file_name,
                "code_snippet": snippet[:4000] if snippet else None,
            },
            output_payload={
                "review_id": review_payload.get("review_id"),
                "code_health_score": review_payload.get("code_health_score", review_payload.get("health_score", 100)),
                "overall_verdict": review_payload.get("overall_verdict", review_payload.get("verdict", "APPROVE")),
                "risk_level": review_payload.get("risk_level", "LOW"),
                "executive_summary": review_payload.get("executive_summary", ""),
                "blast_radius_summary": review_payload.get("blast_radius_summary", ""),
                "findings": review_payload.get("findings", []),
                "generated_tests": review_payload.get("generated_tests", []),
            },
        )
    except Exception as e:
        print(f"[History] Warning: could not persist Code Reviewer history: {e}")


# ==================== AUTHENTICATION ROUTES ====================

@app.post("/api/auth/login")
async def login(req: LoginRequest):
    """
    Authenticates a user via 1-click GitHub or email, persisting session to SQLite.
    Supports storing user GitHub Personal Access Token or OAuth token with repo scope.
    """
    user = database.authenticate_or_create_user(
        email=req.email,
        name=req.name,
        provider=req.provider,
        access_token=req.access_token,
        oauth_scope="repo,read:user,user:email"
    )
    return {
        "status": "authenticated",
        "user": user,
        "token": user.get("token")
    }


@app.get("/api/auth/github")
async def github_oauth_redirect(request: Request):
    """
    Direct OAuth entry point: immediately redirects browser to GitHub OAuth authorization.
    """
    cfg = _resolve_github_oauth_config(request)
    client_id = cfg["client_id"] or "Ov23liABOQ93ZUTcDSjg"
    redirect_uri = cfg["redirect_uri"]
    scope = os.environ.get("GITHUB_OAUTH_SCOPE", "repo,read:user,user:email")
    print(
        f"[GitHub OAuth] /api/auth/github -> redirect_uri={redirect_uri} | "
        f"base_url={cfg['base_url']} | client_id_configured={bool(cfg['client_id'])}",
        flush=True,
    )
    auth_url = (
        f"https://github.com/login/oauth/authorize?"
        f"client_id={client_id}&redirect_uri={redirect_uri}&scope={scope}"
    )
    return RedirectResponse(url=auth_url, status_code=302)


@app.get("/api/auth/github/authorize")
async def github_authorize(request: Request):
    """
    Returns GitHub OAuth authorization URL requesting full 'repo' scope for private repositories.
    Dynamically infers redirect_uri from GITHUB_REDIRECT_URI or the current server host/scheme.
    """
    cfg = _resolve_github_oauth_config(request)
    client_id = cfg["client_id"]
    redirect_uri = cfg["redirect_uri"]
    scope = "repo,read:user,user:email"
    print(
        f"[GitHub OAuth] /api/auth/github/authorize -> redirect_uri={redirect_uri} | "
        f"base_url={cfg['base_url']} | client_id_configured={bool(client_id)}",
        flush=True,
    )
    auth_url = (
        f"https://github.com/login/oauth/authorize?"
        f"client_id={client_id}&redirect_uri={redirect_uri}&scope={scope}"
    )
    return {
        "status": "ready",
        "scope": scope,
        "auth_url": auth_url,
        "redirect_uri": redirect_uri,
        "client_id_configured": bool(client_id),
        "message": "Authenticate with GitHub to grant Argus 'repo' scope for private repository inspection."
    }


@app.get("/api/auth/github/callback")
async def github_oauth_callback_get(code: str, request: Request):
    """
    Standard browser OAuth redirect handler: receives 'code' query parameter from GitHub,
    exchanges for access token with 'repo' scope, saves session, and redirects to frontend.
    """
    import httpx
    cfg = _resolve_github_oauth_config(request)
    client_id = cfg["client_id"]
    client_secret = cfg["client_secret"]
    base_url = cfg["base_url"]
    redirect_uri = cfg["redirect_uri"]
    print(
        f"[GitHub OAuth] /api/auth/github/callback -> redirect_uri={redirect_uri} | "
        f"has_code={bool(code)} | client_id_configured={bool(client_id)}",
        flush=True,
    )

    if not client_id or not client_secret:
        return RedirectResponse(url=f"{base_url}/?auth_error=oauth_not_configured")

    async with httpx.AsyncClient(timeout=15.0) as client:
        token_res = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "redirect_uri": redirect_uri
            }
        )
        token_data = token_res.json()
        access_token = token_data.get("access_token")
        if not access_token:
            return RedirectResponse(url=f"{base_url}/?auth_error=token_exchange_failed")

        user_res = await client.get(
            "https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "Argus-Agentic-Code-Reviewer"
            }
        )
        gh_user = user_res.json()
        email = gh_user.get("email") or f"{gh_user.get('login', 'developer')}@github.user"
        name = gh_user.get("name") or gh_user.get("login") or "GitHub Developer"
        avatar_url = gh_user.get("avatar_url") or ""

        user = database.authenticate_or_create_user(
            email=email,
            name=name,
            provider="GitHub",
            access_token=access_token,
            oauth_scope="repo",
            avatar_url=avatar_url
        )
        session_token = user.get("token")

        # 302 Redirect to / passing the token in the URL for the frontend to catch
        response = RedirectResponse(url=f"/?token={session_token}", status_code=302)
        _apply_auth_cookies(response, request, session_token=session_token, user=user, github_token=access_token)
        return response


def _is_https_request(request: Request) -> bool:
    """Detects HTTPS directly or behind reverse proxies (e.g., Vercel x-forwarded-proto)."""
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if forwarded_proto:
        return forwarded_proto == "https"
    return (request.url.scheme or "").lower() == "https"


def _resolve_base_url(request: Request) -> str:
    """Builds public base URL honoring x-forwarded-proto and x-forwarded-host headers."""
    forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    if forwarded_host:
        scheme = "https" if _is_https_request(request) else (request.url.scheme or "http")
        return f"{scheme}://{forwarded_host}".rstrip("/")

    raw_base = str(request.base_url).rstrip("/")
    if _is_https_request(request) and raw_base.startswith("http://"):
        return "https://" + raw_base[len("http://"):]
    return raw_base


def _resolve_oauth_config(request: Request, prefix: str, callback_path: str) -> Dict[str, str]:
    """Reads OAuth settings from .env / environment and builds exact redirect_uri."""
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=config.BASE_DIR / ".env", override=False)

    client_id = (os.environ.get(f"{prefix}_CLIENT_ID") or getattr(config, f"{prefix}_CLIENT_ID", "") or "").strip()
    client_secret = (os.environ.get(f"{prefix}_CLIENT_SECRET") or getattr(config, f"{prefix}_CLIENT_SECRET", "") or "").strip()
    base_url = _resolve_base_url(request)
    env_redirect = (os.environ.get(f"{prefix}_REDIRECT_URI") or getattr(config, f"{prefix}_REDIRECT_URI", "") or "").strip()
    redirect_uri = env_redirect or f"{base_url}{callback_path}"
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "base_url": base_url,
        "redirect_uri": redirect_uri,
    }


def _resolve_github_oauth_config(request: Request) -> Dict[str, str]:
    """Reads GitHub OAuth settings from .env / environment and builds exact redirect_uri."""
    return _resolve_oauth_config(request, "GITHUB", "/api/auth/github/callback")


def _resolve_google_oauth_config(request: Request) -> Dict[str, str]:
    """Reads Google OAuth settings from .env / environment and builds exact redirect_uri."""
    return _resolve_oauth_config(request, "GOOGLE", "/api/auth/google/callback")


def _should_use_secure_cookie(request: Request) -> bool:
    """Returns False on localhost/127.0.0.1 HTTP, and True on HTTPS origins (including Vercel proxy)."""
    forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip().split(":")[0].lower()
    hostname = forwarded_host or (request.url.hostname or "").lower()
    is_local = hostname in ("localhost", "127.0.0.1", "0.0.0.0", "::1")
    return _is_https_request(request) and not is_local


def _apply_auth_cookies(
    response: RedirectResponse,
    request: Request,
    session_token: str,
    user: Dict[str, Any],
    github_token: Optional[str] = None,
) -> None:
    """Sets HTTP-only session cookies (DB-backed + stateless HMAC fallback) cleanly."""
    is_secure = _should_use_secure_cookie(request)
    cookie_opts = dict(httponly=True, secure=is_secure, samesite="lax", max_age=30 * 24 * 3600, path="/")
    response.set_cookie(key="session_token", value=session_token, **cookie_opts)
    signed_val = session_token if session_token.startswith("argus1.") else database.create_signed_session_token(user)
    response.set_cookie(key=database.SIGNED_SESSION_COOKIE_NAME, value=signed_val, **cookie_opts)
    if github_token:
        response.set_cookie(key="github_token", value=github_token, **cookie_opts)


@app.get("/api/auth/google")
async def google_oauth_redirect(request: Request):
    """
    Direct Google OAuth2 entry point: redirects browser to Google's OAuth2 authorization URL.
    Requests openid, email, and profile scopes.
    """
    import urllib.parse
    cfg = _resolve_google_oauth_config(request)
    print(
        f"[Google OAuth] /api/auth/google -> redirect_uri={cfg['redirect_uri']} | "
        f"base_url={cfg['base_url']} | client_id_configured={bool(cfg['client_id'])}",
        flush=True,
    )

    if not cfg["client_id"] or not cfg["client_secret"]:
        print(
            "[Google OAuth] ERROR: GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET is missing.",
            flush=True,
        )
        return RedirectResponse(url="/?auth_error=google_oauth_not_configured", status_code=302)

    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": cfg["redirect_uri"],
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "consent",
    }
    auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{urllib.parse.urlencode(params)}"
    return RedirectResponse(url=auth_url, status_code=302)


@app.get("/api/auth/google/callback")
async def google_oauth_callback_get(
    request: Request,
    code: Optional[str] = None,
    error: Optional[str] = None,
    error_description: Optional[str] = None,
):
    """
    Standard browser Google OAuth2 redirect handler: exchanges code for access token,
    retrieves user profile from Google userinfo API, persists session in SQLite,
    sets session_token cookie, and redirects to frontend with ?token={session_token}.
    """
    import httpx
    import urllib.parse

    cfg = _resolve_google_oauth_config(request)
    print(
        f"[Google OAuth] /api/auth/google/callback -> redirect_uri={cfg['redirect_uri']} | "
        f"has_code={bool(code)} | error={error}",
        flush=True,
    )

    if error or not code:
        print(
            f"[Google OAuth] Callback error from Google: error={error!r} description={error_description!r}",
            flush=True,
        )
        err_code = urllib.parse.quote(error or "google_code_missing")
        return RedirectResponse(url=f"/?auth_error={err_code}", status_code=302)

    if not cfg["client_id"] or not cfg["client_secret"]:
        print("[Google OAuth] ERROR: Missing GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET in callback.", flush=True)
        return RedirectResponse(url="/?auth_error=google_oauth_not_configured", status_code=302)

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            token_res = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "code": code,
                    "grant_type": "authorization_code",
                    "redirect_uri": cfg["redirect_uri"],
                },
            )
            if token_res.status_code != 200:
                print(
                    f"[Google OAuth] Token exchange failed ({token_res.status_code}): {token_res.text}",
                    flush=True,
                )
                return RedirectResponse(url="/?auth_error=google_token_exchange_failed", status_code=302)

            token_data = token_res.json()
            access_token = token_data.get("access_token")
            if not access_token:
                print(f"[Google OAuth] access_token missing in token response: {token_data}", flush=True)
                return RedirectResponse(url="/?auth_error=google_token_missing", status_code=302)

            user_res = await client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if user_res.status_code != 200:
                print(
                    f"[Google OAuth] Userinfo fetch failed ({user_res.status_code}): {user_res.text}",
                    flush=True,
                )
                return RedirectResponse(url="/?auth_error=google_userinfo_failed", status_code=302)

            google_user = user_res.json()
    except Exception as exc:
        print(f"[Google OAuth] Network exception during Google OAuth exchange: {exc}", flush=True)
        return RedirectResponse(url="/?auth_error=google_oauth_network_error", status_code=302)

    email = google_user.get("email") or f"{google_user.get('id', 'user')}@google.user"
    name = google_user.get("name") or google_user.get("given_name") or "Google User"
    avatar_url = google_user.get("picture") or ""

    user = database.authenticate_or_create_user(
        email=email,
        name=name,
        provider="Google",
        access_token=access_token,
        oauth_scope="openid email profile",
        avatar_url=avatar_url,
    )
    session_token = user.get("token")
    print(
        f"[Google OAuth] Authenticated Google user email={email} "
        f"avatar_url_present={bool(avatar_url)} -> setting session cookie",
        flush=True,
    )

    response = RedirectResponse(url=f"/?token={session_token}", status_code=302)
    _apply_auth_cookies(response, request, session_token=session_token, user=user)
    return response


@app.post("/api/auth/github/callback")
async def github_oauth_callback(req: GitHubOAuthCallbackRequest, request: Request):
    """
    Exchanges GitHub OAuth code for access token with 'repo' scope,
    retrieves user profile, and registers the session in SQLite.
    """
    import httpx
    cfg = _resolve_github_oauth_config(request)
    client_id = req.client_id or cfg["client_id"]
    client_secret = req.client_secret or cfg["client_secret"]
    redirect_uri = cfg["redirect_uri"]
    print(
        f"[GitHub OAuth] POST /api/auth/github/callback -> redirect_uri={redirect_uri} | "
        f"client_id_configured={bool(client_id)}",
        flush=True,
    )

    async with httpx.AsyncClient(timeout=15.0) as client:
        token_res = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": req.code,
                "redirect_uri": redirect_uri
            }
        )
        token_data = token_res.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise HTTPException(status_code=400, detail=f"Failed to acquire access token from GitHub: {token_data}")

        user_res = await client.get(
            "https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "Argus-Agentic-Code-Reviewer"
            }
        )
        gh_user = user_res.json()
        email = gh_user.get("email") or f"{gh_user.get('login', 'developer')}@github.user"
        name = gh_user.get("name") or gh_user.get("login") or "GitHub Developer"
        avatar_url = gh_user.get("avatar_url") or ""

        user = database.authenticate_or_create_user(
            email=email,
            name=name,
            provider="GitHub",
            access_token=access_token,
            oauth_scope="repo,read:user,user:email",
            avatar_url=avatar_url
        )
        return {
            "status": "authenticated",
            "user": user,
            "token": user.get("token"),
            "scope": "repo,read:user,user:email"
        }


@app.get("/api/user/me")
async def get_current_user_profile(request: Request, authorization: Optional[str] = Header(None)):
    """
    Session check endpoint: reads session/github_token cookie (or Authorization header).
    If valid, uses the token to fetch the user profile from https://api.github.com/user.
    Returns {"logged_in": True, "avatar_url": avatar_url}.
    If invalid/missing, returns 401 Unauthorized {"logged_in": False}.
    """
    github_token = request.cookies.get("github_token")
    session_token = request.cookies.get("session_token") or request.cookies.get(database.SIGNED_SESSION_COOKIE_NAME)

    if not github_token and not session_token and authorization:
        raw_auth = authorization.replace("Bearer ", "").strip()
        if raw_auth.startswith(("ghp_", "gho_", "github_pat_")):
            github_token = raw_auth
        else:
            session_token = raw_auth

    user_record = None
    if session_token:
        user_record = database.get_user_by_session(session_token)
    if not user_record:
        signed_cookie = request.cookies.get(database.SIGNED_SESSION_COOKIE_NAME)
        if signed_cookie and signed_cookie != session_token:
            user_record = database.verify_signed_session_token(signed_cookie)
    if user_record:
        if user_record.get("provider", "GitHub") != "GitHub":
            return {
                "logged_in": True,
                "avatar_url": user_record.get("avatar_url") or "",
                "login": user_record.get("email", "").split("@")[0],
                "name": user_record.get("name") or user_record.get("email", "").split("@")[0],
                "email": user_record.get("email"),
                "provider": user_record.get("provider", "Google"),
            }
        if not github_token and user_record.get("access_token"):
            github_token = user_record["access_token"]

    if not github_token and not session_token:
        return JSONResponse(
            status_code=401,
            content={"logged_in": False, "detail": "Session cookie or credentials not found."}
        )

    import httpx
    if github_token:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                res = await client.get(
                    "https://api.github.com/user",
                    headers={
                        "Authorization": f"Bearer {github_token}",
                        "Accept": "application/vnd.github.v3+json",
                        "User-Agent": "Argus-Agentic-Code-Reviewer"
                    }
                )
                if res.status_code == 200:
                    gh_user = res.json()
                    avatar_url = gh_user.get("avatar_url") or ""
                    return {
                        "logged_in": True,
                        "avatar_url": avatar_url,
                        "login": gh_user.get("login"),
                        "name": gh_user.get("name"),
                        "provider": "GitHub",
                    }
        except Exception:
            pass

    # Fallback: check SQLite database for stored user profile
    if user_record:
        return {
            "logged_in": True,
            "avatar_url": user_record.get("avatar_url") or "",
            "login": user_record.get("email", "").split("@")[0],
            "name": user_record.get("name") or user_record.get("email", "").split("@")[0],
            "email": user_record.get("email"),
            "provider": user_record.get("provider", "Google"),
        }

    return JSONResponse(
        status_code=401,
        content={"logged_in": False, "detail": "Invalid or expired session."}
    )


@app.get("/api/auth/session")
async def get_session(authorization: Optional[str] = Header(None)):
    """
    Verifies user session token against the SQLite sessions table.
    """
    if not authorization:
        raise HTTPException(status_code=401, detail="No session token provided.")
    token = authorization.replace("Bearer ", "").strip()
    user = database.get_user_by_session(token)
    if not user:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    return {"status": "valid", "user": user}


@app.post("/api/auth/logout")
async def logout(request: Request, authorization: Optional[str] = Header(None)):
    """
    Terminates the active session in SQLite and clears HTTP-Only cookies.
    """
    session_token = request.cookies.get("session_token") or request.cookies.get(database.SIGNED_SESSION_COOKIE_NAME)
    if authorization:
        session_token = authorization.replace("Bearer ", "").strip()
    if session_token:
        database.terminate_session(session_token)
    signed_cookie = request.cookies.get(database.SIGNED_SESSION_COOKIE_NAME)
    if signed_cookie and signed_cookie != session_token:
        database.terminate_session(signed_cookie)
    response = JSONResponse(content={"status": "logged_out"})
    response.delete_cookie(key="session_token", path="/")
    response.delete_cookie(key=database.SIGNED_SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key="github_token", path="/")
    return response


# ==================== GITHUB USER REPOSITORIES (FEATURE 2) ====================

@app.get("/api/user/repos")
@app.get("/api/github/user-repos")
async def get_user_repositories(request: Request, authorization: Optional[str] = Header(None)):
    """
    Fetches the authenticated user's repositories (public and private) from GitHub.
    Uses the user's stored OAuth token with 'repo' scope from cookie or authorization header.
    """
    token = request.cookies.get("github_token")
    if not token and authorization and authorization.startswith("Bearer "):
        raw_t = authorization.replace("Bearer ", "").strip()
        if raw_t.startswith(("ghp_", "gho_", "github_pat_")):
            token = raw_t
    if not token:
        auth_user = get_authenticated_user(request, authorization)
        if auth_user and auth_user.get("provider", "GitHub") == "GitHub" and auth_user.get("access_token"):
            token = auth_user["access_token"]

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please sign in with GitHub to view your repositories."
        )

    import httpx
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "Argus-Agentic-Code-Reviewer"
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.get(
                "https://api.github.com/user/repos?sort=updated&per_page=100&affiliation=owner,collaborator,organization_member",
                headers=headers
            )
            if res.status_code == 401:
                raise HTTPException(status_code=401, detail="GitHub access token expired or invalid. Please sign in again.")
            elif res.status_code == 403:
                raise HTTPException(status_code=403, detail="GitHub API rate limit exceeded or access forbidden.")
            elif res.status_code != 200:
                raise HTTPException(status_code=res.status_code, detail=f"Failed to fetch repositories from GitHub: {res.text}")

            repos_data = res.json()
            clean_repos = []
            for r in repos_data:
                clean_repos.append({
                    "id": r.get("id"),
                    "name": r.get("name"),
                    "full_name": r.get("full_name"),
                    "owner": r.get("owner", {}).get("login"),
                    "private": r.get("private", False),
                    "description": r.get("description") or "",
                    "html_url": r.get("html_url"),
                    "default_branch": r.get("default_branch", "main"),
                    "updated_at": r.get("updated_at"),
                    "stargazers_count": r.get("stargazers_count", 0),
                    "language": r.get("language") or "Code"
                })

            return {
                "status": "success",
                "count": len(clean_repos),
                "repositories": clean_repos
            }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error connecting to GitHub: {str(e)}")


# ==================== SYSTEM HEALTH ====================

@app.get("/api/health")
async def health_check():
    has_api_key = bool(config.GEMINI_API_KEY or os.getenv("GEMINI_API_KEY"))
    return {
        "status": "healthy",
        "agent": "Argus Autonomous Code Security Shield",
        "database": "SQLite Persistent Storage Active",
        "gemini_live_enabled": has_api_key,
        "default_model": config.GEMINI_MODEL,
        "historical_benchmarks_count": len(HISTORICAL_BENCHMARKS),
        "total_persisted_reviews": len(database.get_all_reviews())
    }


@app.post("/api/github/fetch-pr")
async def fetch_github_pr(req: GitHubFetchRequest, authorization: Optional[str] = Header(None)):
    try:
        user_token = get_user_github_token(authorization)
        pr_info = await github_client.fetch_repository_changes(req.github_url, token=user_token)
        return pr_info
    except GitHubAccessDeniedError as e:
        raise HTTPException(status_code=403, detail={
            "error": "ACCESS_REQUIRED",
            "message": e.message,
            "owner": e.owner,
            "repo": e.repo,
            "access_url": e.access_url
        })
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# ==================== CODE REVIEW & REAL-TIME STREAMING ====================

@app.post("/api/review")
async def start_review(req: ReviewRequest, request: Request, authorization: Optional[str] = Header(None)):
    diff_to_review = ""
    repo = req.repo_name
    title = req.pr_title
    desc = req.pr_description
    gt = None

    # 1. If benchmark_id provided, load from dataset
    if req.benchmark_id:
        match = next((b for b in HISTORICAL_BENCHMARKS if b["id"] == req.benchmark_id), None)
        if not match:
            raise HTTPException(status_code=404, detail=f"Benchmark '{req.benchmark_id}' not found.")
        diff_to_review = match["diff_content"]
        repo = match["repo"]
        title = f"Historical Benchmark: {match['name']}"
        desc = match["description"]
        gt = GroundTruthComparison(
            benchmark_id=match["id"],
            cve_id=match.get("cve_id"),
            expected_issue_type=match["expected_issue_type"],
            expected_file=match["expected_file"],
            expected_line_range=match["expected_lines"]
        )

    # 2. If GitHub URL provided (repo, PR, or commit), fetch live diff
    elif req.github_url:
        try:
            user_token = get_user_github_token(authorization, request=request)
            gh_data = await github_client.fetch_repository_changes(req.github_url, token=user_token)
            diff_to_review = gh_data["diff"]
            repo = gh_data["repo"]
            title = gh_data["title"]
            desc = gh_data["description"]
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to fetch changes from GitHub: {str(e)}")

    # 3. If raw code pasted directly
    elif (req.raw_code and req.raw_code.strip()) or (req.code and req.code.strip()):
        effective_code = (req.raw_code or req.code or "").strip()
        effective_file = req.file_path or req.file_name or "main.py"
        diff_to_review = format_raw_code_as_diff(effective_code, effective_file)
        if not title or title == "Proposed Changes":
            title = f"Security Audit: {effective_file}"

    # 4. If diff_text provided
    elif req.diff_text and req.diff_text.strip():
        diff_to_review = format_raw_code_as_diff(req.diff_text, req.file_name or "main.py")

    if not diff_to_review or not diff_to_review.strip():
        raise HTTPException(status_code=400, detail="No code or link provided to review. Please paste your code or provide a link.")

    # Custom LLM Client if user supplied ephemeral key in request
    llm = LLMClient(api_key=req.api_key) if req.api_key else orchestrator.llm_client
    custom_orch = ReviewOrchestrator(llm_client=llm)

    # Execute review
    final_state = await custom_orch.run_review(
        diff_text=diff_to_review,
        repo_name=repo,
        pr_title=title,
        pr_description=desc,
        ground_truth=gt
    )

    user = get_authenticated_user(request, authorization)
    user_id = user["id"] if user else None
    user_email = user.get("email") if user else None
    final_state.user_id = user_id
    final_state.user_email = user_email

    # Persist in-memory & to SQLite database + UserHistory
    review_dict = final_state.model_dump()
    REVIEWS_CACHE[final_state.review_id] = final_state
    database.save_review_record(review_dict, user_id=user_id, user_email=user_email)
    _save_code_review_to_user_history(user, req, repo, title, review_dict)

    return final_state


@app.post("/api/sentinel/scan")
@app.post("/api/repository/analyze")
async def scan_repository(req: ReviewRequest, request: Request, authorization: Optional[str] = Header(None)):
    """
    Repository-Aware Sentinel: Multi-File Static Analysis Pipeline.
    Runs whole-repository static analysis, cross-file AST taint-tracking,
    and local Semgrep execution. Returns normalized schema.
    """
    diff_to_review = ""
    effective_code = (req.raw_code or req.code or "").strip()
    effective_file = req.file_path or req.file_name or "main.py"
    if req.github_url:
        user_token = get_user_github_token(authorization, request=request)
        gh_data = await github_client.fetch_repository_changes(req.github_url, token=user_token)
        diff_to_review = gh_data["diff"]
    elif effective_code:
        diff_to_review = format_raw_code_as_diff(effective_code, effective_file)
    elif req.diff_text and req.diff_text.strip():
        diff_to_review = req.diff_text

    result = repository_analyzer.analyze(
        diff_text=diff_to_review,
        repo_name=req.repo_name,
        pr_title=req.pr_title
    )

    user = get_authenticated_user(request, authorization)
    user_id = user["id"] if user else None
    user_email = user.get("email") if user else None
    if isinstance(result, dict):
        result_to_save = dict(result)
        result_to_save["review_id"] = str(uuid.uuid4())[:8]
        result_to_save["repo_name"] = req.repo_name
        result_to_save["pr_title"] = req.pr_title
        result_to_save["code_health_score"] = result.get("health_score", 100)
        result_to_save["overall_verdict"] = result.get("verdict", "APPROVE")
        result_to_save["risk_level"] = "HIGH" if result.get("verdict") in ["BLOCK", "REQUEST_CHANGES"] else "LOW"
        result_to_save["user_id"] = user_id
        result_to_save["user_email"] = user_email
        database.save_review_record(result_to_save, user_id=user_id, user_email=user_email)
        _save_code_review_to_user_history(user, req, req.repo_name, req.pr_title, result_to_save)
        result["review_id"] = result_to_save["review_id"]

    return result


@app.post("/api/review/stream")
async def start_review_stream(req: ReviewRequest, request: Request, authorization: Optional[str] = Header(None)):
    """
    Streams stage-by-stage security analysis events via Server-Sent Events (SSE).
    Allows frontend to visualize exact real-time execution instead of timers.
    """
    diff_to_review = ""
    repo = req.repo_name
    title = req.pr_title
    desc = req.pr_description
    gt = None

    if req.benchmark_id:
        match = next((b for b in HISTORICAL_BENCHMARKS if b["id"] == req.benchmark_id), None)
        if not match:
            raise HTTPException(status_code=404, detail=f"Benchmark '{req.benchmark_id}' not found.")
        diff_to_review = match["diff_content"]
        repo = match["repo"]
        title = f"Historical Benchmark: {match['name']}"
        desc = match["description"]
        gt = GroundTruthComparison(
            benchmark_id=match["id"],
            cve_id=match.get("cve_id"),
            expected_issue_type=match["expected_issue_type"],
            expected_file=match["expected_file"],
            expected_line_range=match["expected_lines"]
        )
    elif req.github_url:
        try:
            user_token = get_user_github_token(authorization, request=request)
            gh_data = await github_client.fetch_repository_changes(req.github_url, token=user_token)
            diff_to_review = gh_data["diff"]
            repo = gh_data["repo"]
            title = gh_data["title"]
            desc = gh_data["description"]
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to fetch changes: {str(e)}")
    elif (req.raw_code and req.raw_code.strip()) or (req.code and req.code.strip()):
        effective_code = (req.raw_code or req.code or "").strip()
        effective_file = req.file_path or req.file_name or "main.py"
        diff_to_review = format_raw_code_as_diff(effective_code, effective_file)
        if not title or title == "Proposed Changes":
            title = f"Security Audit: {effective_file}"
    elif req.diff_text and req.diff_text.strip():
        diff_to_review = format_raw_code_as_diff(req.diff_text, req.file_name or "main.py")

    if not diff_to_review or not diff_to_review.strip():
        raise HTTPException(status_code=400, detail="No code or link provided to review.")

    llm = LLMClient(api_key=req.api_key) if req.api_key else orchestrator.llm_client
    custom_orch = ReviewOrchestrator(llm_client=llm)

    async def event_generator():
        last_state = None
        async for state in custom_orch.run_review_stream(
            diff_text=diff_to_review,
            repo_name=repo,
            pr_title=title,
            pr_description=desc,
            ground_truth=gt
        ):
            last_state = state
            data_json = state.model_dump_json()
            yield f"data: {data_json}\n\n"

        if last_state:
            user = get_authenticated_user(request, authorization)
            user_id = user["id"] if user else None
            user_email = user.get("email") if user else None
            last_state.user_id = user_id
            last_state.user_email = user_email
            review_dict = last_state.model_dump()
            REVIEWS_CACHE[last_state.review_id] = last_state
            database.save_review_record(review_dict, user_id=user_id, user_email=user_email)
            _save_code_review_to_user_history(user, req, repo, title, review_dict)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


@app.get("/api/review/{review_id}")
async def get_review(review_id: str, request: Request, authorization: Optional[str] = Header(None)):
    user = get_authenticated_user(request, authorization)
    user_id = user["id"] if user else None
    user_email = user.get("email") if user else None

    # Check in-memory cache then SQLite
    if review_id in REVIEWS_CACHE:
        cached = REVIEWS_CACHE[review_id]
        if user_id and getattr(cached, "user_id", None) and cached.user_id != user_id:
            raise HTTPException(status_code=403, detail="Forbidden: You do not have access to this audit.")
        return cached
    
    db_review = database.get_review_by_id(review_id, user_id=user_id, user_email=user_email)
    if db_review:
        return db_review
    raise HTTPException(status_code=404, detail="Review not found.")


# ==================== PERSISTENT AUDIT HISTORY ====================

@app.get("/api/history")
async def get_history(request: Request, authorization: Optional[str] = Header(None)):
    """
    Returns persistent audit history from SQLite database exclusively for the authenticated user.
    Guarantees strict privacy: users cannot view each other's scans.
    """
    user = get_authenticated_user(request, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized access to audit history.")

    user_id = user["id"]
    user_email = user.get("email")
    history_items = database.get_reviews_by_user(user_id=user_id, user_email=user_email)
    return {"history": history_items, "total": len(history_items)}


@app.delete("/api/history")
async def clear_history(request: Request, authorization: Optional[str] = Header(None)):
    """
    Clears saved audit records from SQLite database exclusively for the authenticated user.
    """
    user = get_authenticated_user(request, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized access to audit history.")

    user_id = user["id"]
    user_email = user.get("email")
    database.clear_reviews_by_user(user_id=user_id, user_email=user_email)
    return {"status": "cleared", "total": 0}


# ==================== UNIFIED ACCOUNT HISTORY (/history & /api/user-history) ====================

@app.get("/history", response_class=HTMLResponse)
async def serve_history_page(request: Request):
    """Renders the account-specific History page tracking Text-to-SQL & Code Reviewer activity."""
    return templates.TemplateResponse(
        request=request,
        name="history.html",
        context={"title": "Activity History | Argus"}
    )


@app.get("/api/user-history")
async def list_user_history_items(
    request: Request,
    tool_type: Optional[str] = None,
    q: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """
    Returns UserHistory entries strictly filtered by the authenticated user's user_id.
    Supports filtering by tool_type ('all', 'text_to_sql', 'code_reviewer') and search keyword 'q'.
    """
    user = get_authenticated_user(request, authorization)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Please sign in with Google or GitHub to save and view your history."
        )

    uid = history_db.resolve_history_user_id(user)
    if tool_type and tool_type.lower() not in ("all", "text_to_sql", "code_reviewer", ""):
        raise HTTPException(status_code=400, detail="Invalid tool_type filter. Expected 'all', 'text_to_sql', or 'code_reviewer'.")

    items = history_db.get_user_history(user_id=uid, tool_type=tool_type, search=q)
    return {
        "items": items,
        "total": len(items),
        "user": {
            "id": uid,
            "name": user.get("name"),
            "email": user.get("email"),
            "provider": user.get("provider"),
        },
    }


@app.get("/api/user-history/{entry_id}")
async def get_single_user_history_item(
    entry_id: int,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """Retrieves a single UserHistory record only after verifying user_id ownership."""
    user = get_authenticated_user(request, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")

    uid = history_db.resolve_history_user_id(user)
    item = history_db.get_history_item_by_id(entry_id=entry_id, user_id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="History item not found.")
    return item


@app.delete("/api/user-history/{entry_id}")
@app.delete("/api/history/{entry_id}")
async def delete_single_user_history_item(
    entry_id: int,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """
    Deletes a single UserHistory record ONLY after verifying user_id ownership.
    Prevents users from deleting another account's history.
    """
    user = get_authenticated_user(request, authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")

    uid = history_db.resolve_history_user_id(user)
    deleted = history_db.delete_history_item(entry_id=entry_id, user_id=uid)
    if not deleted:
        raise HTTPException(status_code=404, detail="History item not found or access denied.")
    return {"status": "deleted", "id": entry_id}


# ==================== REALITY BENCHMARKS ====================

@app.get("/api/benchmark/dataset")
async def get_benchmark_dataset():
    return {
        "benchmarks": HISTORICAL_BENCHMARKS,
        "total": len(HISTORICAL_BENCHMARKS)
    }


@app.post("/api/benchmark/run")
async def run_benchmarks():
    global BENCHMARK_CACHE
    results = await benchmark_runner.run_benchmark_suite()
    BENCHMARK_CACHE = results
    return results


@app.get("/api/benchmark/results")
async def get_benchmark_results():
    global BENCHMARK_CACHE
    if not BENCHMARK_CACHE:
        BENCHMARK_CACHE = await benchmark_runner.run_benchmark_suite()
    return BENCHMARK_CACHE


# Mount frontend static assets
if config.FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(config.FRONTEND_DIR)), name="static")

    @app.get("/")
    async def serve_index():
        return FileResponse(str(config.FRONTEND_DIR / "index.html"))


# ==================== TEXT-TO-SQL WITH CLARIFICATION ENGINE ====================
from text_to_sql.router import text_to_sql_router

app.include_router(text_to_sql_router, prefix="/text-to-sql", tags=["Text-to-SQL"])


@app.get("/tools/text-to-sql")
async def redirect_tools_text_to_sql():
    """Convenience redirect for tools navigation."""
    return RedirectResponse(url="/text-to-sql", status_code=307)

