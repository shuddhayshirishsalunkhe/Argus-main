import urllib.parse
import pytest
import httpx
from starlette.testclient import TestClient

from backend.app import app
from backend.db import database
from backend.agent.llm_client import LLMClient
from text_to_sql.engine import TextToSqlEngine
from text_to_sql.sample_db import get_sample_ecommerce_schema


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.asyncio
async def test_autonomous_mode_without_gemini_api_key(monkeypatch):
    """
    Verifies both Agentic Code Reviewer and Text-to-SQL work cleanly
    in autonomous mode when GEMINI_API_KEY is empty or placeholder.
    """
    monkeypatch.setenv("GEMINI_API_KEY", "")
    llm = LLMClient(api_key="   ")
    assert llm.is_live_llm_enabled is False
    stage_out = await llm.generate_json("```python\neval(x)\n```", "stage2_security")
    assert "findings" in stage_out

    placeholder_llm = LLMClient(api_key="your_gemini_api_key")
    assert placeholder_llm.is_live_llm_enabled is False

    sql_engine = TextToSqlEngine(api_key="")
    assert sql_engine.is_live is False
    schema = get_sample_ecommerce_schema()
    resp = await sql_engine.evaluate_and_generate(
        schema=schema,
        question="What is our total revenue from completed orders?"
    )
    assert resp.status == "success"
    assert resp.sql_query is not None


def test_google_oauth_unconfigured_redirects_cleanly(client, monkeypatch):
    """When GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are missing, /api/auth/google redirects to auth_error."""
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "")
    from backend import config
    monkeypatch.setattr(config, "GOOGLE_CLIENT_ID", "")
    monkeypatch.setattr(config, "GOOGLE_CLIENT_SECRET", "")

    resp = client.get("/api/auth/google", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/?auth_error=google_oauth_not_configured"


def test_google_oauth_redirect_logs_exact_uri_and_uses_env(client, monkeypatch, capsys):
    """Verifies /api/auth/google builds the exact redirect_uri and logs it."""
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-google-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-google-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback")

    resp = client.get("/api/auth/google", follow_redirects=False)
    assert resp.status_code == 302
    loc = resp.headers["location"]
    assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?")

    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    assert parsed["client_id"] == ["test-google-client-id.apps.googleusercontent.com"]
    assert parsed["redirect_uri"] == ["http://localhost:8000/api/auth/google/callback"]

    captured = capsys.readouterr().out
    assert "redirect_uri=http://localhost:8000/api/auth/google/callback" in captured


def test_google_oauth_callback_error_param_handled_gracefully(client, monkeypatch):
    """If Google returns ?error=access_denied without code, callback redirects cleanly instead of 422."""
    resp = client.get("/api/auth/google/callback?error=access_denied", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/?auth_error=access_denied"


def test_google_oauth_full_callback_flow_and_session_cookie(client, monkeypatch):
    """
    End-to-end mocked Google OAuth callback test:
    - Exchanges authorization code via https://oauth2.googleapis.com/token
    - Fetches Google profile via https://www.googleapis.com/oauth2/v2/userinfo
    - Persists Google user & session in SQLite
    - Sets session_token cookie with HttpOnly, SameSite=lax, non-Secure on localhost
    - /api/user/me returns provider='Google' cleanly without hitting GitHub API
    """
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback")

    class DummyResp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload
            self.text = str(payload)

        def json(self):
            return self._payload

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, data=None):
            assert url == "https://oauth2.googleapis.com/token"
            assert data["redirect_uri"] == "http://localhost:8000/api/auth/google/callback"
            assert data["code"] == "sample_google_auth_code"
            return DummyResp(200, {"access_token": "ya29.mock_google_access_token"})

        async def get(self, url, headers=None):
            assert url == "https://www.googleapis.com/oauth2/v2/userinfo"
            return DummyResp(200, {
                "id": "10987654321",
                "email": "oauth.verify@gmail.com",
                "name": "OAuth Verify User",
                "picture": "https://lh3.googleusercontent.com/a/mock-avatar",
            })

    monkeypatch.setattr(httpx, "AsyncClient", DummyAsyncClient)

    try:
        cb_resp = client.get(
            "http://localhost:8000/api/auth/google/callback?code=sample_google_auth_code",
            follow_redirects=False,
        )
        assert cb_resp.status_code == 302
        loc = cb_resp.headers["location"]
        assert loc.startswith("/?token=")
        token = loc.split("?token=")[1]

        set_cookie = cb_resp.headers.get("set-cookie", "")
        assert f"session_token={token}" in set_cookie
        assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()
        assert "SameSite=lax" in set_cookie or "samesite=lax" in set_cookie.lower()
        assert "; Secure" not in set_cookie  # Must be False on localhost HTTP

        # Verify /api/user/me recognizes Google session cleanly
        me_resp = client.get("/api/user/me", headers={"Authorization": f"Bearer {token}"})
        assert me_resp.status_code == 200
        me_data = me_resp.json()
        assert me_data["logged_in"] is True
        assert me_data["provider"] == "Google"
        assert me_data["email"] == "oauth.verify@gmail.com"
        assert me_data["avatar_url"] == "https://lh3.googleusercontent.com/a/mock-avatar"
    finally:
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = 'oauth.verify@gmail.com')")
            conn.execute("DELETE FROM users WHERE email = 'oauth.verify@gmail.com'")
            conn.commit()


def test_empty_avatar_does_not_overwrite_saved_google_picture():
    """Passing an empty avatar_url on re-login preserves an existing Google profile picture."""
    test_email = "avatar.preserve@gmail.com"
    pic_url = "https://lh3.googleusercontent.com/a/preserved-avatar"
    try:
        u1 = database.authenticate_or_create_user(
            email=test_email,
            name="Avatar User",
            provider="Google",
            access_token="tok1",
            oauth_scope="openid email profile",
            avatar_url=pic_url,
        )
        assert u1["avatar_url"] == pic_url

        u2 = database.authenticate_or_create_user(
            email=test_email,
            name="Avatar User",
            provider="Google",
            access_token="tok2",
            oauth_scope="openid email profile",
            avatar_url="",
        )
        assert u2["avatar_url"] == pic_url
    finally:
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?)", (test_email,))
            conn.execute("DELETE FROM users WHERE email = ?", (test_email,))
            conn.commit()


def test_avatar_images_have_no_referrer_policy():
    """Ensures frontend JS and base navbar template apply referrerpolicy='no-referrer' to user avatars."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    app_js = (root / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    base_html = (root / "templates" / "base.html").read_text(encoding="utf-8")

    assert "no-referrer" in app_js
    assert "referrerpolicy" in app_js.lower()
    assert 'referrerpolicy="no-referrer"' in base_html


def test_github_oauth_redirect_logs_exact_uri(client, monkeypatch, capsys):
    """Verifies /api/auth/github uses localhost callback URI and logs exact redirect_uri."""
    monkeypatch.setenv("GITHUB_REDIRECT_URI", "http://localhost:8000/api/auth/github/callback")

    resp = client.get("/api/auth/github", follow_redirects=False)
    assert resp.status_code == 302
    loc = resp.headers["location"]
    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    assert parsed["redirect_uri"] == ["http://localhost:8000/api/auth/github/callback"]

    captured = capsys.readouterr().out
    assert "[GitHub OAuth] /api/auth/github -> redirect_uri=http://localhost:8000/api/auth/github/callback" in captured


def test_serverless_auth_database_url_normalization_and_hmac_fallback(client, monkeypatch):
    """
    Verifies:
    1. database.py normalizes postgres:// / postgresql:// to postgresql+psycopg:// when DATABASE_URL is set.
    2. Stateless HMAC session tokens keep users authenticated across simulated cold starts
       (even after deleting DB session rows).
    """
    assert database._normalize_auth_database_url("postgres://u:p@host/db") == "postgresql+psycopg://u:p@host/db"
    assert database._normalize_auth_database_url("postgresql://u:p@host/db") == "postgresql+psycopg://u:p@host/db"

    monkeypatch.setenv("SESSION_SECRET", "unit-test-hmac-secret-key")
    monkeypatch.setenv("DATABASE_URL", "")
    test_email = "serverless.hmac@gmail.com"
    try:
        u = database.authenticate_or_create_user(
            email=test_email,
            name="Serverless User",
            provider="Google",
            avatar_url="https://lh3.googleusercontent.com/a/serverless-pic",
        )
        token = u["token"]
        assert token.startswith("argus1.")

        # Tampered token must fail
        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        assert database.verify_signed_session_token(tampered) is None

        # Delete DB session row to simulate a Vercel cold start on another instance
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()

        # Stateless HMAC fallback keeps /api/user/me authenticated cleanly
        me_resp = client.get("/api/user/me", headers={"Authorization": f"Bearer {token}"})
        assert me_resp.status_code == 200
        me_data = me_resp.json()
        assert me_data["logged_in"] is True
        assert me_data["email"] == test_email
        assert me_data["avatar_url"] == "https://lh3.googleusercontent.com/a/serverless-pic"
    finally:
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?)", (test_email,))
            conn.execute("DELETE FROM users WHERE email = ?", (test_email,))
            conn.commit()


def test_https_proxy_headers_on_vercel_for_oauth_and_cookies(client, monkeypatch):
    """
    Verifies x-forwarded-proto=https & x-forwarded-host work properly for OAuth redirect_uri
    and Secure session cookies on Vercel HTTPS reverse proxy.
    """
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "proxy-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "proxy-client-secret")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "")
    from backend import config
    monkeypatch.setattr(config, "GOOGLE_REDIRECT_URI", "")

    resp = client.get(
        "/api/auth/google",
        headers={
            "x-forwarded-proto": "https",
            "x-forwarded-host": "argus-demo.vercel.app",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(resp.headers["location"]).query)
    assert parsed["redirect_uri"] == ["https://argus-demo.vercel.app/api/auth/google/callback"]

    # Also test Secure cookie behind x-forwarded-proto=https during callback
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "https://argus-demo.vercel.app/api/auth/google/callback")

    class DummyResp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload
            self.text = str(payload)

        def json(self):
            return self._payload

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, data=None):
            return DummyResp(200, {"access_token": "ya29.proxy_tok"})

        async def get(self, url, headers=None):
            return DummyResp(200, {
                "email": "proxy.https@gmail.com",
                "name": "Proxy User",
                "picture": "https://lh3.googleusercontent.com/a/proxy-pic",
            })

    monkeypatch.setattr(httpx, "AsyncClient", DummyAsyncClient)
    try:
        cb_resp = client.get(
            "/api/auth/google/callback?code=proxy_code",
            headers={
                "x-forwarded-proto": "https",
                "x-forwarded-host": "argus-demo.vercel.app",
            },
            follow_redirects=False,
        )
        assert cb_resp.status_code == 302
        set_cookie = cb_resp.headers.get("set-cookie", "")
        assert "; Secure" in set_cookie or "; secure" in set_cookie.lower()
        assert "argus_signed_session=" in set_cookie
    finally:
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = 'proxy.https@gmail.com')")
            conn.execute("DELETE FROM users WHERE email = 'proxy.https@gmail.com'")
            conn.commit()


def test_vercel_bundle_excludes_gitignore_requirements_and_cleanup():
    """Verifies final Vercel excludeFiles, .gitignore venv exclusions, lean uvicorn req, and stray file cleanup."""
    import json
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent

    vercel_cfg = json.loads((root / "vercel.json").read_text(encoding="utf-8"))
    exclude = vercel_cfg["functions"]["backend/app.py"]["excludeFiles"]
    for pattern in ("data/**", "tests/**", "sample_data/**", ".git/**"):
        assert pattern in exclude

    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    for entry in ("venv/", ".venv/", "env/"):
        assert entry in gitignore

    reqs = (root / "requirements.txt").read_text(encoding="utf-8")
    assert "uvicorn>=0.28.0" in reqs
    assert "uvicorn[standard]" not in reqs

    import tomllib
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["vercel"]["entrypoint"] == "backend.app:app"
    expected_deps = [line.strip() for line in reqs.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert pyproject["project"]["dependencies"] == expected_deps

    assert not (root / "3.1.0").exists()
    assert not (root / "1079260.lua").exists()
