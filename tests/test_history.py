import pytest
from starlette.testclient import TestClient

from backend.app import app
from backend.db import database, history_db
from text_to_sql.sample_db import get_sample_ecommerce_schema


@pytest.fixture
def client(tmp_path):
    # Isolate UserHistory DB to a temporary SQLite file per test run
    temp_db_url = f"sqlite:///{tmp_path / 'test_argus_history.db'}"
    history_db.reconfigure_history_engine(temp_db_url)
    yield TestClient(app)


def _create_temp_user(email: str, name: str, provider: str):
    return database.authenticate_or_create_user(
        email=email,
        name=name,
        provider=provider,
        access_token=f"tok_{name.lower().replace(' ', '_')}",
        avatar_url="https://example.com/avatar.png",
    )


def _cleanup_temp_user(email: str, token: str):
    with database.get_db_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.execute("DELETE FROM users WHERE email = ?", (email.lower(),))
        conn.commit()


def test_history_sqlalchemy_model_and_database_url_normalization(monkeypatch):
    """Verifies UserHistory schema, Vercel PostgreSQL DATABASE_URL normalization, and VERCEL /tmp SQLite fallback."""
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert history_db._normalize_database_url(None) == "sqlite:///./argus_history.db"
    assert history_db._normalize_database_url("postgres://u:p@host:5432/db") == "postgresql+psycopg://u:p@host:5432/db"
    assert history_db._normalize_database_url("postgresql://u:p@host:5432/db") == "postgresql+psycopg://u:p@host:5432/db"

    monkeypatch.setenv("VERCEL", "1")
    assert history_db._normalize_database_url(None) == "sqlite:////tmp/argus_history.db"
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@host:5432/prod")
    assert history_db._normalize_database_url(None) == "postgresql+psycopg://u:p@host:5432/prod"

    cols = {c.name for c in history_db.UserHistory.__table__.columns}
    assert {"id", "user_id", "tool_type", "title", "input_payload", "output_payload", "created_at"}.issubset(cols)


def test_vercel_config_files_and_readonly_fs_guards():
    """Verifies pyproject.toml, vercel.json, .gitignore, requirements.txt, and VERCEL /tmp path logic."""
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    pyproject_text = (root / "pyproject.toml").read_text(encoding="utf-8")
    assert '[tool.vercel]' in pyproject_text
    assert 'entrypoint = "backend.app:app"' in pyproject_text

    vercel_cfg = json.loads((root / "vercel.json").read_text(encoding="utf-8"))
    assert vercel_cfg["functions"]["backend/app.py"]["maxDuration"] == 60

    reqs = (root / "requirements.txt").read_text(encoding="utf-8")
    assert "pytest" not in reqs
    assert "sqlalchemy" in reqs
    assert "psycopg[binary]" in reqs

    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    for entry in (".env", "argus_history.db", "data/argus.db", "data/text_to_sql_sessions/", "__pycache__/"):
        assert entry in gitignore

    db_src = (root / "backend" / "db" / "database.py").read_text(encoding="utf-8")
    assert 'Path("/tmp/argus.db")' in db_src

    mgr_src = (root / "text_to_sql" / "db_manager.py").read_text(encoding="utf-8")
    assert 'Path("/tmp/text_to_sql_sessions")' in mgr_src


def test_history_endpoints_require_authentication(client):
    """Unauthenticated access to /api/user-history returns 401."""
    r1 = client.get("/api/user-history")
    assert r1.status_code == 401
    assert "google" in r1.json()["detail"].lower() or "github" in r1.json()["detail"].lower()

    r2 = client.delete("/api/user-history/1")
    assert r2.status_code == 401


def test_autosave_text_to_sql_and_code_reviewer_with_strict_user_isolation(client):
    """
    Verifies:
    1. Logged-in user running Text-to-SQL auto-saves with tool_type='text_to_sql'.
    2. Logged-in user running Code Reviewer auto-saves with tool_type='code_reviewer'.
    3. Logged-out user does not crash or save orphaned records (saved_to_history=False).
    4. Account B cannot view or delete Account A's history items.
    5. Tool filter tabs and search queries filter accurately.
    """
    alice_email = "alice.history.test@gmail.com"
    bob_email = "bob.history.test@github.user"
    alice = _create_temp_user(alice_email, "Alice Tester", "Google")
    bob = _create_temp_user(bob_email, "Bob Tester", "GitHub")
    alice_headers = {"Authorization": f"Bearer {alice['token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['token']}"}

    try:
        schema = get_sample_ecommerce_schema().model_dump()

        # 1. Anonymous Text-to-SQL query -> does not persist
        anon_resp = client.post(
            "/text-to-sql/api/generate-sql",
            json={
                "schema_info": schema,
                "question": "What is our total revenue from completed orders?",
            },
        )
        assert anon_resp.status_code == 200
        assert anon_resp.json()["saved_to_history"] is False

        # 2. Alice runs Text-to-SQL query (post-clarification) -> auto-saved
        sql_resp = client.post(
            "/text-to-sql/api/generate-sql",
            headers=alice_headers,
            json={
                "schema_info": schema,
                "question": "Show top products by rating",
                "selected_clarification": "Highest Customer Rating",
            },
        )
        assert sql_resp.status_code == 200
        assert sql_resp.json()["saved_to_history"] is True

        # 3. Alice runs Agentic Code Reviewer -> auto-saved
        rev_resp = client.post(
            "/api/review",
            headers=alice_headers,
            json={
                "repo_name": "acme/payment-gateway",
                "pr_title": "Checkout API Harden",
                "file_name": "checkout.py",
                "raw_code": "def pay(q):\n    return eval(q)\n",
            },
        )
        assert rev_resp.status_code == 200

        # 4. Bob runs his own Text-to-SQL query
        bob_sql_resp = client.post(
            "/text-to-sql/api/generate-sql",
            headers=bob_headers,
            json={
                "schema_info": schema,
                "question": "What is our total revenue from completed orders?",
            },
        )
        assert bob_sql_resp.status_code == 200
        assert bob_sql_resp.json()["saved_to_history"] is True

        # 5. Verify Alice sees ONLY her 2 items (1 text_to_sql, 1 code_reviewer)
        alice_all = client.get("/api/user-history", headers=alice_headers)
        assert alice_all.status_code == 200
        alice_items = alice_all.json()["items"]
        assert len(alice_items) == 2
        assert all(it["user_id"] == alice_email for it in alice_items)

        # Verify tool_type filter
        alice_sql_only = client.get("/api/user-history?tool_type=text_to_sql", headers=alice_headers).json()["items"]
        assert len(alice_sql_only) == 1
        assert alice_sql_only[0]["tool_type"] == "text_to_sql"
        assert "sql_query" in alice_sql_only[0]["output_payload"]

        alice_rev_only = client.get("/api/user-history?tool_type=code_reviewer", headers=alice_headers).json()["items"]
        assert len(alice_rev_only) == 1
        assert alice_rev_only[0]["tool_type"] == "code_reviewer"
        assert "findings" in alice_rev_only[0]["output_payload"]

        # Verify keyword search
        alice_search = client.get("/api/user-history?q=payment-gateway", headers=alice_headers).json()["items"]
        assert len(alice_search) == 1
        assert alice_search[0]["tool_type"] == "code_reviewer"

        # 6. Verify Bob sees ONLY his 1 item
        bob_all = client.get("/api/user-history", headers=bob_headers).json()["items"]
        assert len(bob_all) == 1
        assert bob_all[0]["user_id"] == bob_email

        # 7. Cross-account isolation on GET/DELETE single item
        alice_item_id = alice_sql_only[0]["id"]
        bob_get_alice = client.get(f"/api/user-history/{alice_item_id}", headers=bob_headers)
        assert bob_get_alice.status_code == 404

        bob_del_alice = client.delete(f"/api/user-history/{alice_item_id}", headers=bob_headers)
        assert bob_del_alice.status_code == 404

        # Alice can delete her own item
        alice_del = client.delete(f"/api/user-history/{alice_item_id}", headers=alice_headers)
        assert alice_del.status_code == 200
        assert alice_del.json()["status"] == "deleted"

        alice_after_del = client.get("/api/user-history", headers=alice_headers).json()["items"]
        assert len(alice_after_del) == 1
    finally:
        _cleanup_temp_user(alice_email, alice["token"])
        _cleanup_temp_user(bob_email, bob["token"])


def test_history_ui_navigation_and_page_elements(client):
    """Verifies top nav History link on all pages and /history page controls."""
    for route in ("/", "/text-to-sql", "/history"):
        r = client.get(route)
        assert r.status_code == 200
        assert 'id="nav-history-link"' in r.text
        assert 'href="/history"' in r.text

    hist_html = client.get("/history").text
    for expected in [
        "history-signin-card",
        "Sign in with Google or GitHub to save and view your history",
        "history-filter-all",
        "history-filter-sql",
        "history-filter-reviewer",
        "history-search-input",
        "View / Re-open",
        "Delete",
    ]:
        assert expected in hist_html, f"Missing element on /history page: {expected}"
