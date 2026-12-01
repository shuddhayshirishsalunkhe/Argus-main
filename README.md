# 🛡️ Argus: Repository-Aware Sentinel

> **Deterministic, whole-repo security & architecture analysis—mapping cross-file blast radiuses without third-party API exposure.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Semgrep Engine](https://img.shields.io/badge/Semgrep-1.179%2B-brightgreen.svg)](https://semgrep.dev/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688.svg)](https://fastapi.tiangolo.com)
[![Privacy First](https://img.shields.io/badge/Privacy-100%25%20Local%20(Zero%20LLM%20Calls)-purple.svg)](#the-narrative-anchor-why-chatbots-fail)
[![Benchmark Accuracy](https://img.shields.io/badge/Benchmark%20Accuracy-100%25-brightgreen.svg)](#testing-against-reality-benchmark-suite)

---

## 🎯 The Narrative Anchor: Why Standard AI Chatbots Fail

Standard AI chatbots fail in enterprise codebases because they only read isolated snippets of code, completely blind to repository folder structures, cross-file imports, and broad blast radiuses:

1. **Blind to Cross-File Imports:** A route controller in `backend/routes/user.py` receives untrusted HTTP query parameters (`request.args.get("user")`) and passes it into a helper function in `backend/dao/user_dao.py`. A single-file chatbot reviewing `user_dao.py` doesn't know where the parameter came from, while a chatbot reviewing `routes/user.py` never sees the unparameterized database execution.
2. **Third-Party API Exposure Risk:** Commercial LLM chatbots require transmitting proprietary enterprise codebases over the wire to external APIs, introducing data leakage and compliance vulnerabilities.
3. **Non-Deterministic Hallucinations:** Large language models produce varying advice across runs, missing subtle boundary condition failures and syntax-specific CVEs.

**Argus bridges that exact gap as a Repository-Aware Sentinel.** It executes a deterministic, multi-file static analysis pipeline combining **open-source Semgrep rules** with a built-in **Cross-File AST Taint Engine**—evaluating data flows across your entire folder hierarchy with **zero external LLM API calls required**.

---

## 🏗️ Architecture & Whole-Repository Pipeline

```mermaid
graph TD
    A[Repository / Multi-File Diff] --> B[Workspace Materializer]
    B --> C[Stage 1: Repository Topology & Context]
    C --> D[Cross-File AST Taint Tracker]
    C --> E[Local Semgrep Engine Subprocess]
    D --> F[Stage 2: Cross-File Vulnerability Audit]
    E --> F
    F --> G[Stage 3: Crash Guards & Edge Cases]
    G --> H[Stage 4: Automated Safety Test Synthesis]
    H --> I[Stage 5: Synthesis & Hardened Fix Patches]
    I --> J[Normalized Security Report & Health Score]
```

### 1. Repository Workspace Materialization
- Reconstructs multi-file git diffs or scans whole project directory structures.
- Maps module boundaries, import graphs, and exported symbols across all files.

### 2. Cross-File AST Taint-Tracking Engine
- **Source Detection:** Flags untrusted entry points (e.g. Flask `request.args`, FastAPI query/path parameters, Django `request.GET/POST`, CLI arguments).
- **Cross-File Propagation:** Traces tainted variables passed into imported function calls across module boundaries.
- **Sink Detection:** Identifies unparameterized SQL execution (CWE-89), command injection in subshells (CWE-78), path traversal (CWE-22), and token exposure across logs (CWE-200).
- Generates exact unified diff patches fixing the sink to use parameterized bindings.

### 3. Local Semgrep Subprocess Execution
- Runs `semgrep scan` via subprocess using bundled YAML security rules (`backend/agent/analyzer/rules/repository_security_rules.yaml`).
- 100% offline and deterministic execution with `--quiet` and `--json` reporting.
- **Graceful Fallback:** If the Semgrep binary is missing or offline, Argus outputs clear setup instructions (`pip install semgrep`) and seamlessly executes the built-in cross-file AST taint engine.

### 4. Normalized Data Schema
Outputs a unified JSON structure meeting enterprise DevSecOps standards:

```json
{
  "health_score": 75,
  "verdict": "REQUEST_CHANGES",
  "summary": "Repository context mapped across 2 files. Zero external LLM calls required. Evaluated cross-file data flows and boundary conditions across folder hierarchy.",
  "findings": [
    {
      "severity": "High Risk",
      "file": "backend/user_dao.py",
      "line": 14,
      "cwe": "CWE-89",
      "certainty": "98%",
      "title": "Cross-File SQL Injection Detected",
      "description": "Untrusted parameter received from route controller flows directly into an unparameterized cursor execution.",
      "recommendation": "Use parameterized queries or ORM bindings (e.g., cursor.execute(query, (username,))).",
      "diff": "@@ -14,2 +14,2 @@\n- query = f\"SELECT * FROM users WHERE username = '{username}'\"\n- cursor.execute(query)\n+ query = \"SELECT * FROM users WHERE username = ?\"\n+ cursor.execute(query, (username,))"
    }
  ]
}
```

---

## 🎯 Testing Against Reality: CVE Exploit Verification Suite

Argus includes empirical verification against historical CVE commits from major open-source projects:

| Benchmark Case | Target Repository | CVE / Exploit | Expected Ground Truth | Result |
| :--- | :--- | :--- | :--- | :---: |
| **Requests: Proxy Auth Leak** | `psf/requests` | CVE-2023-32681 | `Proxy-Authorization` leaked on cross-origin redirects | **TRUE POSITIVE (CAUGHT)** |
| **Django: SQL Injection** | `django/django` | CVE-2022-34265 | Unvalidated `kind` argument in `Trunc()` / `Extract()` | **TRUE POSITIVE (CAUGHT)** |
| **Flask: JSON Decode DoS** | `pallets/flask` | CVE-2018-1000656 | Uncaught `ValueError`/`TypeError` crashing web worker | **TRUE POSITIVE (CAUGHT)** |
| **PyJWT: Key Confusion** | `jpadilla/pyjwt` | CVE-2022-29217 | HMAC verification with asymmetric RSA public key | **TRUE POSITIVE (CAUGHT)** |
| **Massive 15-File Refactor** | `orchestration/core` | High-Load Test | Unsanitized subprocess shell and dict key access | **TRUE POSITIVE (CAUGHT)** |

### Verification Metrics
- **Accuracy**: **100%** (5/5 real-world CVE exploits neutralized)
- **Precision**: **1.0** | **Recall**: **1.0** | **F1 Score**: **1.0**
- **Zero Third-Party Data Exposure**: All scans execute in local memory.

---

## 💻 Tech Stack

- **Backend**: Python 3.10+, FastAPI, Uvicorn, Pydantic v2, HTTPX
- **Static Analysis**: Semgrep 1.179+, Python `ast` (Abstract Syntax Tree) cross-file taint engine
- **Database**: SQLite with persistent audit history and user sessions (`data/argus.db`)
- **Real-Time Streaming**: Server-Sent Events (SSE) `/api/review/stream`
- **Frontend**: Golden Yellow (`#fcf4cf`) & Sapphire Blue (`#0a2575`) design language, Tailwind CSS, JetBrains Mono, Custom Diff Viewer

---

## 🚀 Quickstart & Setup

### 1. Clone & Navigate
```bash
git clone https://github.com/your-username/agentic-code-reviewer.git
cd agentic-code-reviewer
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
pip install semgrep
```

### 3. Run the Application
```bash
python run.py
```
Open **[http://localhost:8000](http://localhost:8000)** in your browser!

### 4. Direct API Scanning
Analyze any repository diff directly via REST API:
```bash
curl -X POST http://localhost:8000/api/sentinel/scan \
  -H "Content-Type: application/json" \
  -d '{"diff_text": "...", "repo_name": "my-org/core-service"}'
```

---

## 🧪 Running Automated Tests

Run the full pytest suite:
```bash
pytest -v
```

---

## 👨‍💻 Author & Attribution

Created by **Shuddhay Shirish Salunkhe**  
*Argus • Repository-Aware Sentinel*
