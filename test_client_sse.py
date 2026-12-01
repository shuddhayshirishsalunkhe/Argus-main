import urllib.request
import json
import time

payload = {
    "repo_name": "custom-code",
    "pr_title": "Security Audit: main.py",
    "pr_description": "",
    "raw_code": "def test():\n    return 'ok'\n",
    "file_name": "main.py"
}

req = urllib.request.Request(
    "http://127.0.0.1:8000/api/review/stream",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"}
)

start = time.time()
print("Connecting to /api/review/stream...")
with urllib.request.urlopen(req) as resp:
    print("Connected! Status:", resp.status)
    while True:
        line = resp.readline()
        if not line:
            break
        decoded = line.decode("utf-8")
        if decoded.startswith("data:"):
            elapsed = time.time() - start
            json_text = decoded[5:].strip()
            data = json.loads(json_text)
            completed_stages = [k for k, v in data.get("stages", {}).items() if v.get("status") == "completed"]
            print(f"[{elapsed:.2f}s] Event! Score: {data.get('code_health_score')}, Completed stages: {completed_stages}")

print(f"Finished after {time.time() - start:.2f}s")
