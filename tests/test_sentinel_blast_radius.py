import urllib.request
import urllib.error
import json
import sys

BASE = 'http://127.0.0.1:8000'

def test_health():
    print('--- 1. HEALTH CHECK ---')
    with urllib.request.urlopen(f'{BASE}/api/health') as resp:
        body = resp.read().decode()
        print('Status:', resp.status, body[:80])
        assert resp.status == 200

def test_oauth_authorize():
    print('\n--- 2. GITHUB OAUTH AUTHORIZE ---')
    with urllib.request.urlopen(f'{BASE}/api/auth/github/authorize') as resp:
        data = json.loads(resp.read().decode())
        print('Auth URL:', data.get('auth_url'))
        auth_url = data.get('auth_url', '')
        assert 'redirect_uri=http://127.0.0.1:8000/api/auth/github/callback' in auth_url
        assert 'scope=repo,read:user,user:email' in auth_url
        print('Authorize check: PASSED')

def test_user_repos():
    print('\n--- 3. USER REPOS (UNAUTHENTICATED & TOKEN) ---')
    try:
        urllib.request.urlopen(f'{BASE}/api/user/repos')
        raise AssertionError('Should have failed with 401')
    except urllib.error.HTTPError as e:
        print('Unauthenticated Status (expected 401):', e.code)
        assert e.code == 401

    req = urllib.request.Request(f'{BASE}/api/user/repos')
    req.add_header('Authorization', 'Bearer dummy_test_token')
    try:
        urllib.request.urlopen(req)
    except urllib.error.HTTPError as e:
        print('Dummy Token GitHub Response:', e.code)
        # Expected failure from GitHub API since token is fake, but routes correctly
        assert e.code in [401, 403, 502, 500]
        print('Repo routing check: PASSED')

def test_review_blast_radius():
    print('\n--- 4. SENTINEL CODE REVIEW & BLAST-RADIUS ---')
    sample_code = (
        "import os\n"
        "import sqlite3\n\n"
        "def run_query(user_input):\n"
        "    api_key = 'AKIAIOSFODNN7EXAMPLE'\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    cursor = conn.cursor()\n"
        "    cursor.execute('SELECT * FROM users WHERE id = ' + user_input)\n"
        "    os.system('echo running query for ' + user_input)\n"
        "    return cursor.fetchall()\n"
    )

    payload = json.dumps({
        'code': sample_code,
        'context': 'database query handler',
        'language': 'python',
        'filename': 'db/queries.py'
    }).encode('utf-8')

    req = urllib.request.Request(
        f'{BASE}/api/review',
        data=payload,
        headers={'Content-Type': 'application/json'}
    )
    with urllib.request.urlopen(req) as resp:
        review_data = json.loads(resp.read().decode())
        print('Review status:', resp.status)
        findings = review_data.get('findings', [])
        print(f'Total findings: {len(findings)}')
        assert len(findings) > 0, "Expected at least one finding"

        validated_blast = False
        for idx, f in enumerate(findings):
            rule_id = f.get('rule_id')
            line = f.get('line')
            blast = f.get('blast_radius')
            print(f"\nFinding #{idx+1}: {rule_id} at line {line}")
            print(f"blast_radius type: {type(blast)}")
            if isinstance(blast, list) and len(blast) > 0:
                print("First blast item:", json.dumps(blast[0], indent=2))
                assert 'line' in blast[0]
                assert 'affected_files' in blast[0]
                assert 'impact_analysis' in blast[0]
                assert 'secondary_leak_check' in blast[0]
                validated_blast = True

        assert validated_blast, "At least one finding must have validated line-wise blast_radius schema"
        print('\nBlast radius schema validation: PASSED')

if __name__ == '__main__':
    test_health()
    test_oauth_authorize()
    test_user_repos()
    test_review_blast_radius()
    print('\n>>> ALL 4 VERIFICATION SUITES PASSED! <<<')
