import os
import time
from typing import List, Dict, Any
from backend.agent.state import AgentReviewState, StageStatus, ReviewFinding, GeneratedTestCase, SeverityLevel, CategoryType
from backend.agent.llm_client import LLMClient
from backend.agent.analyzer.static_analyzer import static_analyzer


async def run_stage_tests(state: AgentReviewState, llm_client: LLMClient) -> AgentReviewState:
    """
    Stage 4: Test Coverage & Regression Verification
    Evaluates whether the proposed changes include sufficient unit and regression tests,
    flags missing test coverage, and automatically synthesizes runnable test suites.
    Uses real AST function discovery to generate test suites targeting actual code.
    """
    stage_key = "stage4_tests"
    stage_status = StageStatus(
        stage_name="4. Test Coverage & Regression Verification",
        stage_key=stage_key,
        status="running",
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        logs=["Evaluating test coverage ratios and modified logic paths...", "Synthesizing automated regression test cases..."]
    )
    state.stages[stage_key] = stage_status
    start_time = time.time()

    primary_file = state.chunks[0].file_path if state.chunks else "main.py"
    ctx = static_analyzer.parse_code_context(state.full_diff, primary_file)

    # Filter: never generate tests for documentation, text, or configuration files
    ext = os.path.splitext(primary_file)[1].lower()
    non_code_exts = {".md", ".markdown", ".txt", ".csv", ".json", ".yaml", ".yml", ".ini", ".toml", ".xml", ".lock", ".env", ".rst", ".svg", ".png", ".jpg"}
    if ext in non_code_exts or (not ctx.functions and not ctx.classes):
        stage_status.logs.append(f"Target `{primary_file}` has zero executable functions or classes; skipping test generation.")
        stage_status.status = "completed"
        stage_status.completed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        stage_status.duration_seconds = round(time.time() - start_time, 2)
        return state

    if llm_client.is_live_llm_enabled:
        prompt = f"""
You are a Principal Quality Assurance & Test Engineering Lead reviewing a pull request for regression risks.
Repository: {state.repo_name}
Title: {state.pr_title}

Pull Request Diff:
```diff
{state.full_diff[:6000]}
```

Current Identified Issues Count: {len(state.findings)}

Perform test gap analysis:
1. Determine if unit tests or regression tests were modified or added to match the new code logic.
2. Flag if critical branch conditions or security checks are untested.
3. Generate complete, executable automated unit test cases (using pytest, jest, or standard unittest) that will prevent regressions and verify the fixes.

Return valid JSON with keys:
- "test_gap_analysis": string summary of missing test coverage
- "missing_test_scenarios": list of strings describing untested scenarios
- "generated_tests": list of objects with:
  - "id": string like "TEST-001"
  - "test_name": string like "test_security_redirect_header_stripping"
  - "target_file": string like "tests/test_sessions.py"
  - "framework": "pytest", "unittest", or "jest"
  - "description": what this test specifically verifies
  - "test_code": complete Python or JavaScript test code
"""
        result = await llm_client.generate_json(prompt, stage_name="test_coverage")
        raw_tests = result.get("generated_tests", [])
        for idx, t in enumerate(raw_tests):
            try:
                test_obj = GeneratedTestCase(
                    id=t.get("id", f"TEST-{idx+1:03d}"),
                    test_name=t.get("test_name", f"test_regression_{idx+1}"),
                    target_file=t.get("target_file", "tests/test_patch.py"),
                    framework=t.get("framework", "pytest"),
                    description=t.get("description", "Automated regression verification test"),
                    test_code=t.get("test_code", "# Automated regression test\nassert True")
                )
                state.generated_tests.append(test_obj)
            except Exception as e:
                print(f"[StageTests] Error parsing test case: {e}")
        missing_scenarios = result.get("missing_test_scenarios", [])
    else:
        # Genuine local test synthesis targeting the actual functions found in code
        stage_status.logs.append(f"Analyzing {len(ctx.functions)} discovered function(s) to generate targeted test fixtures...")
        local_tests, missing_scenarios = static_analyzer.generate_tests(ctx, state.findings)
        state.generated_tests.extend(local_tests)

    # Check if tests are missing from the diff
    has_test_files = any("test" in chunk.file_path.lower() for chunk in state.chunks)
    if not has_test_files and missing_scenarios:
        finding = ReviewFinding(
            id="TEST-GAP-01",
            stage="Test Coverage & Regression",
            category=CategoryType.TEST_COVERAGE,
            file_path=primary_file,
            start_line=1,
            end_line=1,
            severity=SeverityLevel.MEDIUM if len(state.findings) == 0 else SeverityLevel.HIGH,
            cwe_id="CWE-1078",
            title="Missing Regression Test Fixtures for Modified Logic",
            description=f"Changes in `{primary_file}` lack automated test coverage for critical paths. Untested scenarios include: {'; '.join(missing_scenarios[:2])}.",
            recommendation=f"Add unit and integration tests under `tests/test_{primary_file}` to assert nominal and edge-case behavior.",
            suggested_diff=None,
            confidence=0.95
        )
        state.findings.append(finding)

    duration = time.time() - start_time
    stage_status.status = "completed"
    stage_status.completed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stage_status.duration_seconds = round(duration, 2)
    stage_status.logs.append(f"Test audit completed in {duration:.2f}s. Generated {len(state.generated_tests)} automated test case(s).")
    stage_status.details = {
        "missing_test_scenarios": missing_scenarios,
        "generated_tests_count": len(state.generated_tests)
    }

    return state
