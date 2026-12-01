"""
Verification Test Suite:
Validates that Repository-Aware Sentinel and Local AST Analyzer detect ALL 5 target CWE classes:
- CWE-798 (Exposed API Credentials & Secrets)
- CWE-89 (SQL Injection across multi-line variable assignment)
- CWE-78 (OS Command Injection across multi-line variable assignment)
- CWE-95 (Dynamic Code Execution via eval/exec)
- CWE-22 (Path Traversal via unsanitized file access)
And confirms the exact normalized schema with blast_radius mapping.
"""
import pytest
from pathlib import Path
from backend.agent.analyzer.static_analyzer import static_analyzer
from backend.agent.analyzer.repository_analyzer import repository_analyzer

def test_vulnerable_app_detects_all_five_cwes():
    vuln_path = Path(__file__).parent / "vulnerable_app.py"
    code = vuln_path.read_text(encoding="utf-8")

    # 1. Test Single-File Static Analyzer
    ctx = static_analyzer.parse_code_context(code, "vulnerable_app.py")
    ast_findings = static_analyzer.analyze_security(ctx)
    cwes_found_ast = {f.cwe_id for f in ast_findings if f.cwe_id}

    print("\n--- AST Findings Detected ---")
    for f in ast_findings:
        print(f"[{f.cwe_id}] {f.title} (Line {f.start_line}) Severity: {f.severity.value}")

    assert "CWE-798" in cwes_found_ast, "CWE-798 (Hardcoded Secrets) must be detected"
    assert "CWE-89" in cwes_found_ast, "CWE-89 (SQL Injection) must be detected"
    assert "CWE-78" in cwes_found_ast, "CWE-78 (Command Injection) must be detected"
    assert "CWE-95" in cwes_found_ast, "CWE-95 (Dynamic Code Execution) must be detected"
    assert "CWE-22" in cwes_found_ast, "CWE-22 (Path Traversal) must be detected"

    # 2. Test Whole-Repository Sentinel Engine
    result = repository_analyzer.analyze(
        diff_text="",
        workspace_path=str(Path(__file__).parent),
        repo_name="sentinel-audit"
    )

    # Validate Exact Normalized Schema
    assert "health_score" in result, "Result must contain health_score"
    assert "verdict" in result, "Result must contain verdict"
    assert "summary" in result, "Result must contain summary"
    assert "findings" in result, "Result must contain findings"
    assert result["verdict"] in ["BLOCK", "REQUEST_CHANGES"], f"Expected BLOCK verdict, got {result['verdict']}"
    assert result["health_score"] < 80, f"Expected health_score < 80, got {result['health_score']}"

    findings = result["findings"]
    cwes_found_sentinel = {f["cwe"] for f in findings}

    print("\n--- Sentinel Findings Detected ---")
    for f in findings:
        if f["file"] == "vulnerable_app.py":
            print(f"[{f['cwe']}] {f['title']} (Line {f['line']}) Blast Radius: {f['blast_radius']}")

    # Verify all 5 CWEs exist in Sentinel output for vulnerable_app.py
    vuln_findings = [f for f in findings if f["file"] == "vulnerable_app.py"]
    vuln_cwes = {f["cwe"] for f in vuln_findings}

    assert "CWE-798" in vuln_cwes, "CWE-798 must be present in Sentinel output"
    assert "CWE-89" in vuln_cwes, "CWE-89 must be present in Sentinel output"
    assert "CWE-78" in vuln_cwes, "CWE-78 must be present in Sentinel output"
    assert "CWE-95" in vuln_cwes, "CWE-95 must be present in Sentinel output"
    assert "CWE-22" in vuln_cwes, "CWE-22 must be present in Sentinel output"

    # Verify every finding has required normalized fields
    for f in vuln_findings:
        assert "severity" in f
        assert "file" in f
        assert "line" in f
        assert "cwe" in f
        assert "certainty" in f
        assert "title" in f
        assert "description" in f
        assert "recommendation" in f
        assert "diff" in f
        assert "blast_radius" in f
        assert len(f["blast_radius"]) > 0

    print("\nSUCCESS: All 5 CWE classes correctly detected with normalized schema & blast radiuses!")

if __name__ == "__main__":
    test_vulnerable_app_detects_all_five_cwes()
