import urllib.request
import json
import sys

def test_endpoints():
    try:
        # 1. Test OAuth authorize URL
        req = urllib.request.Request("http://127.0.0.1:8000/api/auth/github/authorize")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            print("GitHub OAuth URL:", data.get("auth_url"))
            print("OAuth Scope:", data.get("scope"))
            assert "scope=repo" in data.get("auth_url", "") or data.get("scope") == "repo,read:user,user:email", "OAuth missing repo scope!"
            print("[PASS] GitHub OAuth URL returns 'repo' scope for private repositories.")

        # 2. Test Sentinel Scan endpoint
        with open("vulnerable_app.py", "r", encoding="utf-8") as f:
            code_content = f.read()

        payload = json.dumps({"code": code_content, "file_path": "vulnerable_app.py"}).encode("utf-8")
        scan_req = urllib.request.Request(
            "http://127.0.0.1:8000/api/sentinel/scan",
            data=payload,
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(scan_req) as resp:
            scan_res = json.loads(resp.read().decode())
            print("Verdict:", scan_res.get("verdict"))
            print("Health Score:", scan_res.get("health_score"))
            findings = scan_res.get("findings", [])
            print("Total Findings:", len(findings))
            cwes = {f.get("cwe") for f in findings}
            print("Detected CWEs:", sorted(list(cwes)))
            
            # Assert all 5 target CWEs detected
            required_cwes = {"CWE-798", "CWE-95", "CWE-22", "CWE-89", "CWE-78"}
            missing = required_cwes - cwes
            if missing:
                print(f"[FAIL] Missing target CWEs: {missing}")
                sys.exit(1)
            else:
                print("[PASS] All 5 required CWEs (CWE-798, CWE-95, CWE-22, CWE-89, CWE-78) detected deterministically!")

            for f in findings:
                print(f"- [{f.get('cwe')}] {f.get('title')} (Severity: {f.get('severity')}, Blast Radius: {f.get('blast_radius')})")

    except Exception as e:
        print(f"Error testing endpoints: {e}")
        sys.exit(1)

if __name__ == "__main__":
    test_endpoints()
