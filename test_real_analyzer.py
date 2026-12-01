import asyncio
from backend.agent.analyzer.static_analyzer import static_analyzer
from backend.agent.orchestrator import ReviewOrchestrator
from backend.agent.llm_client import LLMClient

def test_static_analyzer_direct():
    print("=== TEST 1: Vulnerable Code (SQLi + Secret + Bare Except) ===")
    vuln_code = (
        "import sqlite3\n"
        "API_KEY = 'super_secret_production_key_12345'\n"
        "def get_user_records(user_id):\n"
        "    conn = sqlite3.connect('users.db')\n"
        "    cur = conn.cursor()\n"
        "    cur.execute(f'SELECT * FROM accounts WHERE id = {user_id}')\n"
        "    try:\n"
        "        return cur.fetchall()\n"
        "    except:\n"
        "        pass\n"
    )
    ctx = static_analyzer.parse_code_context(vuln_code, "account_service.py")
    sec_findings = static_analyzer.analyze_security(ctx)
    err_findings = static_analyzer.analyze_error_handling(ctx)
    tests, gaps = static_analyzer.generate_tests(ctx, sec_findings)
    synth = static_analyzer.synthesize_review(ctx, sec_findings + err_findings, "my-repo", "PR")

    print(f"File: {ctx.file_path}, Discovered functions: {[f['name'] for f in ctx.functions]}")
    print(f"Security Findings Count: {len(sec_findings)}")
    for f in sec_findings:
        print(f"  -> [{f.severity.value}] {f.title} (Line {f.start_line}) CWE: {f.cwe_id}")
    print(f"Error Findings Count: {len(err_findings)}")
    for f in err_findings:
        print(f"  -> [{f.severity.value}] {f.title} (Line {f.start_line})")
    print(f"Health Score: {synth['code_health_score']}/100, Verdict: {synth['overall_verdict']}")
    print(f"Generated Tests Count: {len(tests)}")
    for t in tests:
        print(f"  -> Test: {t.test_name} for {t.target_file}")

    assert any("SQL" in f.title for f in sec_findings), "SQLi should be detected"
    assert any("Secret" in f.title or "Credential" in f.title for f in sec_findings), "Secret should be detected"
    assert any("Bare Except" in f.title or "Swallow" in f.title for f in err_findings), "Bare except should be detected"
    assert synth["overall_verdict"] == "BLOCK", "Verdict should be BLOCK"

    print("\n=== TEST 2: Clean Code (Zero Vulnerabilities) ===")
    clean_code = (
        "def multiply(a: int, b: int) -> int:\n"
        "    '''Safely multiplies two integers.'''\n"
        "    return a * b\n"
        "\n"
        "def divide(a: float, b: float) -> float:\n"
        "    if b == 0:\n"
        "        raise ValueError('Cannot divide by zero')\n"
        "    return a / b\n"
    )
    ctx_clean = static_analyzer.parse_code_context(clean_code, "math_utils.py")
    sec_clean = static_analyzer.analyze_security(ctx_clean)
    err_clean = static_analyzer.analyze_error_handling(ctx_clean)
    synth_clean = static_analyzer.synthesize_review(ctx_clean, sec_clean + err_clean, "my-repo", "PR")

    print(f"File: {ctx_clean.file_path}, Functions: {[f['name'] for f in ctx_clean.functions]}")
    print(f"Security Findings Count: {len(sec_clean)}")
    print(f"Health Score: {synth_clean['code_health_score']}/100, Verdict: {synth_clean['overall_verdict']}")
    assert len(sec_clean) == 0, "Clean code should have 0 security findings"
    assert synth_clean["overall_verdict"] == "APPROVE", "Clean code verdict should be APPROVE"
    assert synth_clean["code_health_score"] == 100, "Clean code health score should be 100"

    print("\n=== TEST 3: JavaScript XSS & Command Injection ===")
    js_code = (
        "const child_process = require('child_process');\n"
        "function runBackup(folder) {\n"
        "    child_process.exec(`tar -czf backup.tar.gz ${folder}`);\n"
        "}\n"
        "function showProfile(userInput) {\n"
        "    document.getElementById('bio').innerHTML = userInput;\n"
        "}\n"
    )
    ctx_js = static_analyzer.parse_code_context(js_code, "backup_tool.js")
    sec_js = static_analyzer.analyze_security(ctx_js)
    print(f"JS Security Findings: {len(sec_js)}")
    for f in sec_js:
        print(f"  -> [{f.severity.value}] {f.title} (Line {f.start_line})")
    assert any("Command" in f.title for f in sec_js), "Node cmd injection should be detected"
    assert any("XSS" in f.title for f in sec_js), "XSS should be detected"

import pytest

@pytest.mark.asyncio
async def test_orchestrator_end_to_end():
    print("\n=== TEST 4: Full Orchestrator Pipeline (No Mock / No API Key) ===")
    from backend.app import format_raw_code_as_diff
    raw_code = (
        "import os\n"
        "def execute_user_script(script_path):\n"
        "    # Directly executes user-controlled script with eval\n"
        "    return eval(script_path)\n"
    )
    diff = format_raw_code_as_diff(raw_code, "executor.py")
    orch = ReviewOrchestrator(llm_client=LLMClient(api_key=""))
    state = await orch.run_review(
        diff_text=diff,
        repo_name="real-test-repo",
        pr_title="Dynamic Script Executor"
    )
    print(f"Review ID: {state.review_id}")
    print(f"Overall Verdict: {state.overall_verdict}")
    print(f"Code Health Score: {state.code_health_score}/100")
    print(f"Total Findings: {len(state.findings)}")
    for f in state.findings:
        print(f"  -> [{f.severity.value}] {f.title} in {f.file_path}:{f.start_line} - {f.description[:80]}...")
    print(f"Generated Tests: {len(state.generated_tests)}")
    for t in state.generated_tests:
        print(f"  -> Test: {t.test_name} ({t.target_file})")

    # Assert that findings specifically target executor.py and eval()
    assert any("eval" in f.title.lower() or "eval" in f.description.lower() for f in state.findings)
    assert any(f.file_path == "executor.py" for f in state.findings)
    assert state.overall_verdict == "BLOCK"
    print("\n>>> ALL REAL AST STATIC ANALYZER TESTS PASSED 100%! <<<")

if __name__ == "__main__":
    test_static_analyzer_direct()
    asyncio.run(test_orchestrator_end_to_end())
