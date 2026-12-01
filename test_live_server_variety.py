import urllib.request
import json

BASE_URL = "http://127.0.0.1:8000"

def audit_snippet(code, filename, title):
    payload = {
        "raw_code": code,
        "file_name": filename,
        "repo_name": "test-repo",
        "pr_title": title
    }
    req = urllib.request.Request(
        f"{BASE_URL}/api/review/stream",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    res = urllib.request.urlopen(req)
    final_state = None
    for line in res:
        line_decoded = line.decode("utf-8").strip()
        if line_decoded.startswith("data: "):
            try:
                data = json.loads(line_decoded[6:])
                if data.get("is_completed"):
                    final_state = data
            except Exception:
                pass
    return final_state

def main():
    print("--- TESTING SNIPPET A: SQL Injection in Python ---")
    code_a = (
        "import sqlite3\n"
        "def fetch_user_by_id(user_id):\n"
        "    conn = sqlite3.connect('database.sqlite')\n"
        "    cursor = conn.cursor()\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "    return cursor.fetchall()\n"
    )
    res_a = audit_snippet(code_a, "user_dao.py", "User DAO Implementation")
    print(f"Snippet A -> Health Score: {res_a['code_health_score']}/100, Verdict: {res_a['overall_verdict']}")
    print(f"Findings in A: {len(res_a['findings'])}")
    for f in res_a['findings']:
        print(f"  [{f['severity']}] {f['title']} in {f['file_path']} at Line {f['start_line']}")
    assert any("SQL" in f["title"] for f in res_a["findings"]), "Must detect SQL Injection"
    assert any(f["file_path"] == "user_dao.py" for f in res_a["findings"]), "Must cite user_dao.py"
    assert any(f["start_line"] == 5 for f in res_a["findings"]), "Must identify exact line 5"

    print("\n--- TESTING SNIPPET B: Clean Code (Zero Vulnerabilities) ---")
    code_b = (
        "def calculate_total_price(price: float, tax_rate: float) -> float:\n"
        "    if price < 0 or tax_rate < 0:\n"
        "        raise ValueError('Price and tax rate must be positive.')\n"
        "    return round(price * (1 + tax_rate), 2)\n"
    )
    res_b = audit_snippet(code_b, "pricing_calculator.py", "Price Calculator Utility")
    print(f"Snippet B -> Health Score: {res_b['code_health_score']}/100, Verdict: {res_b['overall_verdict']}")
    print(f"Findings in B: {len(res_b['findings'])}")
    for f in res_b['findings']:
        print(f"  [{f['severity']}] {f['title']}")
    assert res_b["overall_verdict"] == "APPROVE", "Clean code verdict must be APPROVE"
    assert res_b["code_health_score"] >= 90, "Clean code score must be >= 90"
    assert not any(f["severity"] in ["CRITICAL", "HIGH"] for f in res_b["findings"]), "Clean code must have no high/critical findings"

    print("\n--- TESTING SNIPPET C: JavaScript XSS in Web App ---")
    code_c = (
        "function renderUserProfile(profile) {\n"
        "    const container = document.getElementById('user-profile');\n"
        "    container.innerHTML = profile.bio;\n"
        "}\n"
    )
    res_c = audit_snippet(code_c, "profile_view.js", "Render User Profile")
    print(f"Snippet C -> Health Score: {res_c['code_health_score']}/100, Verdict: {res_c['overall_verdict']}")
    print(f"Findings in C: {len(res_c['findings'])}")
    for f in res_c['findings']:
        print(f"  [{f['severity']}] {f['title']} in {f['file_path']} at Line {f['start_line']}")
    assert any("XSS" in f["title"] for f in res_c["findings"]), "Must detect XSS"
    assert any(f["file_path"] == "profile_view.js" for f in res_c["findings"]), "Must cite profile_view.js"
    assert any(f["start_line"] == 3 for f in res_c["findings"]), "Must identify exact line 3"

    print("\n=======================================================")
    print("SUCCESS: EVERY PROJECT RECEIVES UNIQUE, REAL AST FINDINGS!")
    print("=======================================================")

if __name__ == "__main__":
    main()
