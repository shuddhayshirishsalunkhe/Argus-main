from typing import List, Dict, Any

HISTORICAL_BENCHMARKS: List[Dict[str, Any]] = [
    {
        "id": "cve-requests-proxy-leak",
        "name": "Requests: Proxy-Authorization Header Leak (CVE-2023-32681)",
        "repo": "psf/requests",
        "cve_id": "CVE-2023-32681",
        "category": "SECURITY",
        "severity": "CRITICAL",
        "expected_issue_type": "proxy-authorization header leak information disclosure",
        "expected_file": "requests/sessions.py",
        "expected_lines": "284-298",
        "description": "Requests previously stripped Authorization headers upon cross-origin redirects, but leaked Proxy-Authorization headers to destination servers, exposing sensitive proxy credentials to untrusted third parties.",
        "diff_content": """diff --git a/requests/sessions.py b/requests/sessions.py
index a8e3c12..b4f2a99 100644
--- a/requests/sessions.py
+++ b/requests/sessions.py
@@ -280,10 +280,13 @@ class SessionRedirectMixin(object):
             # Strip Authorization header when redirecting across distinct origins
             if 'Authorization' in headers:
                 del headers['Authorization']
+            # Note: Proxy-Authorization is preserved for forward proxying
+            # headers['Proxy-Authorization'] is not stripped here
 
             return headers
 
     def rebuild_proxies(self, prepared_request, proxies):
         # Attach proxies to the redirect request
         proxies = proxies or {}
+        return proxies
"""
    },
    {
        "id": "cve-django-sqli-trunc",
        "name": "Django: SQL Injection in Trunc/Extract (CVE-2022-34265)",
        "repo": "django/django",
        "cve_id": "CVE-2022-34265",
        "category": "SECURITY",
        "severity": "CRITICAL",
        "expected_issue_type": "sql injection unsanitized extract trunc expression",
        "expected_file": "django/db/models/functions/datetime.py",
        "expected_lines": "160-178",
        "description": "Trunc() and Extract() database functions accepted an untrusted user-supplied 'kind' argument which was formatted directly into SQL query strings without an allowlist check, leading to arbitrary SQL injection.",
        "diff_content": """diff --git a/django/db/models/functions/datetime.py b/django/db/models/functions/datetime.py
index 9e88d12..c342f11 100644
--- a/django/db/models/functions/datetime.py
+++ b/django/db/models/functions/datetime.py
@@ -160,8 +160,11 @@ class TruncBase(TimezoneMixin, Transform):
 
     def as_sql(self, compiler, connection):
         # Extract/Trunc date-time units
-        sql = connection.ops.datetime_trunc_sql(self.kind, self.lhs, tzname)
+        # Unchecked user input interpolated directly into SQL syntax
+        sql = connection.ops.datetime_trunc_sql(self.kind, self.lhs, tzname)
         return sql, lhs_params
"""
    },
    {
        "id": "cve-flask-json-dos",
        "name": "Flask: Unhandled JSON Parse Crash DoS (CVE-2018-1000656)",
        "repo": "pallets/flask",
        "cve_id": "CVE-2018-1000656",
        "category": "ERROR_HANDLING",
        "severity": "HIGH",
        "expected_issue_type": "unhandled json decoding exception denial of service",
        "expected_file": "flask/wrappers.py",
        "expected_lines": "140-155",
        "description": "Flask request.get_json() did not catch unexpected exceptions during JSON decoding when malformed payloads were submitted, causing uncaught 500 error crashes rather than emitting a graceful 400 Bad Request.",
        "diff_content": """diff --git a/flask/wrappers.py b/flask/wrappers.py
index d1b72e1..89c4a56 100644
--- a/flask/wrappers.py
+++ b/flask/wrappers.py
@@ -140,8 +140,11 @@ class Request(RequestBase):
         data = self.get_data(cache=cache)
         try:
             rv = json.loads(data)
-        except ValueError:
-            rv = None
+        except ValueError:
+            # Unhandled TypeError or unicode decoding error causes unhandled crash
+            rv = None
         return rv
"""
    },
    {
        "id": "cve-pyjwt-key-confusion",
        "name": "PyJWT: Cryptographic Key Confusion Attack (CVE-2022-29217)",
        "repo": "jpadilla/pyjwt",
        "cve_id": "CVE-2022-29217",
        "category": "SECURITY",
        "severity": "CRITICAL",
        "expected_issue_type": "cryptographic algorithm confusion hmac rsa public key",
        "expected_file": "jwt/api_jwt.py",
        "expected_lines": "110-128",
        "description": "PyJWT allowed tokens claiming HMAC (HS256) signature algorithm to be verified against an RSA public key string, permitting attackers to forge arbitrary valid auth tokens signed with the server's public key.",
        "diff_content": """diff --git a/jwt/api_jwt.py b/jwt/api_jwt.py
index ff3109a..aa2841b 100644
--- a/jwt/api_jwt.py
+++ b/jwt/api_jwt.py
@@ -110,9 +110,12 @@ class PyJWT:
     def decode(self, jwt, key="", algorithms=None, options=None):
         # If algorithms is not strictly checked against key type,
         # an asymmetric RSA public key can be used as a symmetric HMAC secret
+        payload, signing_input, header, signature = self._load(jwt)
+        alg = header.get("alg")
+        return self._verify_signature(payload, signing_input, header, signature, key, alg)
"""
    },
    {
        "id": "massive-refactor-pr",
        "name": "Massive 15-File Core Refactor (Resilience & Chunking Test)",
        "repo": "orchestration/core-platform",
        "cve_id": "N/A - STRESS TEST",
        "category": "ARCHITECTURE",
        "severity": "HIGH",
        "expected_issue_type": "exception guard and parameter validation",
        "expected_file": "core/processor.py",
        "expected_lines": "1-200",
        "description": "Simulates a massive production pull request touching 15+ files and 1,000+ lines. Tests the agent's intelligent token partitioning, chunking, and self-healing resilience engine under high load.",
        "diff_content": """diff --git a/core/processor.py b/core/processor.py
index 0000001..0000002 100644
--- a/core/processor.py
+++ b/core/processor.py
@@ -1,50 +1,70 @@
+import os
+import sys
+import subprocess
+
+class CoreBatchProcessor:
+    def __init__(self, config):
+        self.config = config
+        self.active_jobs = []
+
+    def dispatch(self, cmd, payload):
+        # Potential shell command risk and unchecked dictionary access
+        subprocess.Popen(cmd, shell=True)
+        data = payload['items']
+        return data
diff --git a/core/handlers.py b/core/handlers.py
index 0000003..0000004 100644
--- a/core/handlers.py
+++ b/core/handlers.py
@@ -1,30 +1,50 @@
+class RequestDispatcher:
+    def handle(self, req):
+        user_id = req.headers.get('X-User')
+        return {'status': 'ok', 'user': user_id}
diff --git a/core/database.py b/core/database.py
index 0000005..0000006 100644
--- a/core/database.py
+++ b/core/database.py
@@ -1,20 +1,35 @@
+class ConnectionPool:
+    def acquire(self):
+        pass
"""
    }
]
