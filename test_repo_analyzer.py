"""
Unit test for Argus Repository-Aware Sentinel (Multi-File Cross-File Taint & Semgrep)
"""
import pytest
from backend.agent.analyzer.repository_analyzer import repository_analyzer

def test_cross_file_taint_sql_injection():
    # Multi-file diff representing:
    # 1. backend/routes.py: receives request.args['username'] and calls user_dao.get_user(username)
    # 2. backend/user_dao.py: executes f"SELECT * FROM users WHERE username = '{username}'"
    diff_text = """
diff --git a/backend/routes.py b/backend/routes.py
new file mode 100644
--- /dev/null
+++ b/backend/routes.py
@@ -0,0 +1,10 @@
+from flask import Flask, request
+from backend import user_dao
+
+app = Flask(__name__)
+
+@app.route("/user")
+def get_user_route():
+    username = request.args.get("username")
+    return user_dao.get_user(username)

diff --git a/backend/user_dao.py b/backend/user_dao.py
new file mode 100644
--- /dev/null
+++ b/backend/user_dao.py
@@ -0,0 +1,8 @@
+import sqlite3
+
+def get_user(username):
+    conn = sqlite3.connect("app.db")
+    cursor = conn.cursor()
+    query = f"SELECT * FROM users WHERE username = '{username}'"
+    cursor.execute(query)
+    return cursor.fetchall()
+"""

    result = repository_analyzer.analyze(diff_text=diff_text, repo_name="test-repo")

    # Assert exact schema keys
    assert "health_score" in result
    assert "verdict" in result
    assert "summary" in result
    assert "findings" in result

    # Check summary copy
    assert "Repository context mapped across" in result["summary"]
    assert "Zero external LLM calls required" in result["summary"]
    assert "Evaluated cross-file data flows and boundary conditions across folder hierarchy" in result["summary"]

    # Check findings
    findings = result["findings"]
    assert len(findings) >= 1
    
    sqli_finding = next((f for f in findings if f["cwe"] == "CWE-89"), None)
    assert sqli_finding is not None
    assert sqli_finding["file"] == "backend/user_dao.py"
    assert "Cross-File" in sqli_finding["title"] or "SQL Injection" in sqli_finding["title"]
    assert "query" in sqli_finding["diff"]
    assert sqli_finding["certainty"] in ["98%", "95%", "96%"]

if __name__ == "__main__":
    test_cross_file_taint_sql_injection()
    print("ALL ASSERTIONS PASSED!")
