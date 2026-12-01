import uvicorn
import os
import sys

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

# Ensure project root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from backend import config

if __name__ == "__main__":
    print("=" * 70)
    print("[ARGUS] AGENTIC CODE REVIEWER")
    print(f"[ARGUS] Server running on http://{config.HOST}:{config.PORT}")
    print("[ARGUS] Autonomous Multi-Stage Pipeline Active")
    print("[ARGUS] Testing Against Reality Benchmark Suite Ready")
    print("=" * 70)
    uvicorn.run("backend.app:app", host=config.HOST, port=config.PORT, reload=False)
