import urllib.request
import urllib.error
import json
import sqlite3
import sys
from pathlib import Path
sys.path.insert(0, '.')

BASE = 'http://127.0.0.1:8000'

def test_github_redirect():
    print('--- 1. DIRECT GITHUB OAUTH REDIRECT ---')
    # Use custom opener that doesn't follow redirects automatically so we can inspect 307
    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def http_error_302(self, req, fp, code, msg, headers):
            return fp
        def http_error_307(self, req, fp, code, msg, headers):
            return fp

    opener = urllib.request.build_opener(NoRedirectHandler)
    req = urllib.request.Request(f'{BASE}/api/auth/github')
    resp = opener.open(req)
    redirect_url = resp.headers.get('Location')
    print('Redirect Location:', redirect_url)
    assert redirect_url is not None, "Expected redirect location header"
    assert 'https://github.com/login/oauth/authorize' in redirect_url
    from backend import config
    expected_client_id = config.GITHUB_CLIENT_ID or 'Ov23liABOQ93ZUTcDSjg'
    assert f'client_id={expected_client_id}' in redirect_url
    assert 'scope=repo,read:user,user:email' in redirect_url
    assert 'redirect_uri=http://localhost:8000/api/auth/github/callback' in redirect_url
    print('Direct OAuth Redirect: PASSED')

def test_database_clean_and_schema():
    print('\n--- 2. DATABASE SCHEMA & PURITY ---')
    db_path = Path('data/argus.db')
    assert db_path.exists(), "argus.db must exist"
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    
    # Check avatar_url column exists in users table
    cursor.execute("PRAGMA table_info(users)")
    cols = [r[1] for r in cursor.fetchall()]
    print('Users table columns:', cols)
    assert 'avatar_url' in cols, "avatar_url column must exist in users table"
    
    # Check no mock user exists
    cursor.execute("SELECT * FROM users WHERE email = 'security.engineer@argus.io'")
    rows = cursor.fetchall()
    print('Mock users in database:', len(rows))
    assert len(rows) == 0, "No mock demo users should exist in database"
    conn.close()
    print('Database schema and purity: PASSED')

def test_session_returns_avatar_url():
    print('\n--- 3. REAL SESSION WITH AVATAR URL ---')
    # Create a test session with real avatar_url
    from backend.db import database
    user = database.authenticate_or_create_user(
        email='test.dev@example.com',
        name='Test Dev',
        provider='GitHub',
        access_token='gho_test_token_12345',
        oauth_scope='repo,read:user,user:email',
        avatar_url='https://avatars.githubusercontent.com/u/1234567?v=4'
    )
    token = user.get('token')
    assert token, "Session token must be generated"
    
    req = urllib.request.Request(f'{BASE}/api/auth/session')
    req.add_header('Authorization', f'Bearer {token}')
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode())
        u = data.get('user', {})
        print('Session user data:', {k: u[k] for k in ('email', 'name', 'avatar_url') if k in u})
        assert u.get('avatar_url') == 'https://avatars.githubusercontent.com/u/1234567?v=4'
    
    # Clean up test user
    with database.get_db_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.execute("DELETE FROM users WHERE email = 'test.dev@example.com'")
        conn.commit()
    print('Session avatar_url retrieval: PASSED')

def test_frontend_markup_clean():
    print('\n--- 4. FRONTEND MARKUP PURITY ---')
    with open('frontend/index.html', 'r', encoding='utf-8') as f:
        html = f.read()
    
    assert 'repo-menu-btn' not in html, "3-dot button #repo-menu-btn must be deleted"
    assert 'auth-modal' not in html, "auth-modal with mock credentials must be deleted"
    assert 'Lead Security Architect' not in html, "Fake title must not be in index.html"
    assert 'auth-repo-container' in html, "auth-repo-container must be present"
    assert 'Sign in with GitHub' in html, "Clean Sign in with GitHub button must be present"
    assert 'repo-menu-dropdown' in html, "Repo dropdown drawer must be present"
    print('Frontend markup purity: PASSED')

if __name__ == '__main__':
    test_github_redirect()
    test_database_clean_and_schema()
    test_session_returns_avatar_url()
    test_frontend_markup_clean()
    print('\n>>> ALL 4 VERIFICATION TESTS PASSED! <<<')
