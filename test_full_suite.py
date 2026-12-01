import urllib.request
import json

BASE_URL = "http://127.0.0.1:8000"

def test_flow():
    print("--- 1. Testing Auth Login ---")
    req = urllib.request.Request(
        f"{BASE_URL}/api/auth/login",
        data=json.dumps({"email": "alex.dev@shieldcorp.io", "name": "Alex Mercer"}).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    res = urllib.request.urlopen(req)
    login_data = json.loads(res.read().decode("utf-8"))
    assert login_data.get("status") in ("ok", "authenticated"), f"Login failed: {login_data}"
    token = login_data["token"]
    user = login_data["user"]
    print(f"Logged in as: {user['name']} ({user['email']}), token: {token[:12]}...")

    print("\n--- 2. Testing Session Validation ---")
    req_sess = urllib.request.Request(
        f"{BASE_URL}/api/auth/session",
        headers={"Authorization": f"Bearer {token}"}
    )
    sess_data = json.loads(urllib.request.urlopen(req_sess).read().decode("utf-8"))
    assert sess_data.get("status") == "valid" and "user" in sess_data, f"Session check failed: {sess_data}"
    print(f"Session valid for user: {sess_data['user']['name']}")

    print("\n--- 3. Testing Pasted Raw Code Review via SSE Stream ---")
    raw_code = (
        "import sqlite3\n"
        "def query_user(user_id):\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    cursor = conn.cursor()\n"
        "    # Unsanitized query string formatting - vulnerable to SQLi\n"
        "    cursor.execute('SELECT * FROM users WHERE id = %s' % user_id)\n"
        "    return cursor.fetchall()\n"
    )
    payload = {
        "raw_code": raw_code,
        "file_name": "database_accessor.py",
        "repo_name": "shieldcorp/auth-service",
        "pr_title": "SQL Database Accessor Security Audit"
    }
    req_stream = urllib.request.Request(
        f"{BASE_URL}/api/review/stream",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}"
        }
    )
    res_stream = urllib.request.urlopen(req_stream)
    assert res_stream.status == 200, f"Expected 200, got {res_stream.status}"

    events = []
    final_result = None
    for line in res_stream:
        line_decoded = line.decode("utf-8").strip()
        if line_decoded.startswith("data: "):
            chunk_str = line_decoded[6:]
            try:
                state_data = json.loads(chunk_str)
                events.append(state_data)
                if state_data.get("is_completed"):
                    final_result = state_data
            except Exception as e:
                pass

    print(f"Received {len(events)} SSE stream states:")
    for idx, ev in enumerate(events, 1):
        stages = ev.get("stages", {})
        active_stages = [k for k, v in stages.items() if v.get("status") in ("running", "completed")]
        print(f"  Event #{idx}: Stages active/completed: {len(active_stages)}/5 | is_completed: {ev.get('is_completed')}")

    if not final_result and events:
        final_result = events[-1]

    assert final_result is not None, "Did not receive state in stream"
    print(f"\nAudit Completed! Health Score: {final_result.get('code_health_score')}/100, Verdict: {final_result.get('overall_verdict')}")
    print(f"Findings Count: {len(final_result.get('findings', []))}")
    for idx, f in enumerate(final_result.get("findings", [])[:3], 1):
        print(f"  [{idx}] {f.get('title')} ({f.get('severity')}) at Lines {f.get('start_line')}-{f.get('end_line')}")

    print("\n--- 4. Testing Audit History Retrieval ---")
    req_hist = urllib.request.Request(
        f"{BASE_URL}/api/history",
        headers={"Authorization": f"Bearer {token}"}
    )
    hist_res = json.loads(urllib.request.urlopen(req_hist).read().decode("utf-8"))
    items = hist_res.get("history", [])
    assert len(items) >= 1, f"Expected at least 1 history item, got {hist_res}"
    latest = items[0]
    print(f"History retrieved {len(items)} audits.")
    print(f"Latest Audit ID: {latest['review_id']}, Target: {latest['repo_name']}, Verdict: {latest['overall_verdict']}")

    print("\n--- 5. Testing Specific Audit Retrieval ---")
    audit_id = latest["review_id"]
    req_detail = urllib.request.Request(f"{BASE_URL}/api/review/{audit_id}")
    detail_data = json.loads(urllib.request.urlopen(req_detail).read().decode("utf-8"))
    assert detail_data["review_id"] == audit_id
    print(f"Audit details verified for ID {audit_id} with score {detail_data['code_health_score']}/100")

    print("\n==========================================")
    print("ALL FULL-STACK SECURITY SHIELD TESTS PASSED!")
    print("==========================================")

if __name__ == "__main__":
    test_flow()
