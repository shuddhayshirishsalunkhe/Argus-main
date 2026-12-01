import time
from typing import List, Dict, Any
from backend.agent.state import AgentReviewState, StageStatus, ReviewFinding, SeverityLevel, CategoryType
from backend.agent.llm_client import LLMClient
from backend.agent.analyzer.static_analyzer import static_analyzer


async def run_stage_errors(state: AgentReviewState, llm_client: LLMClient) -> AgentReviewState:
    """
    Stage 3: Missing Error Handling & Edge Cases
    Checks for unhandled exceptions, bare catches, missing guards, and resource leaks.
    Uses real AST inspection of actual syntax trees when in local mode.
    """
    stage_key = "stage3_errors"
    stage_status = StageStatus(
        stage_name="3. Missing Error Handling & Edge Cases",
        stage_key=stage_key,
        status="running",
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        logs=["Auditing exception handling safety...", "Analyzing edge cases (null dereference, bounds, resource leaks)..."]
    )
    state.stages[stage_key] = stage_status
    start_time = time.time()

    error_findings: List[ReviewFinding] = []

    for chunk in state.chunks:
        if llm_client.is_live_llm_enabled:
            prompt = f"""
You are an expert friendly programming mentor helping beginners write resilient code without unexpected crashes.
Review the code changes for crash risks and bugs. You MUST write all explanations in simple, clear, non-technical, beginner-friendly language without technical jargon.

Target File: {chunk.file_path}
Line Range: {chunk.start_line} - {chunk.end_line}

Code Diff Chunk:
```diff
{chunk.content}
```

Scan for:
1. Missing checks before accessing variables (e.g. trying to read something that might be empty or None)
2. Operations that could fail without handling (e.g. network timeouts, bad JSON, missing keys)
3. Unhandled asynchronous promises or background failures
4. Edge cases like empty lists, zero values, or unexpected characters
5. Leaving files or network connections open

Return valid JSON with key "findings" containing a list of objects with:
- "id": string like "ERR-001"
- "file_path": string matching the affected file
- "start_line": integer line number
- "end_line": integer line number
- "severity": "CRITICAL", "HIGH", "MEDIUM", or "LOW"
- "title": plain-English problem statement (e.g., "The app could crash if user data is missing")
- "description": frame this as "What went wrong?" - explain the bug simply, as if speaking to a beginner
- "recommendation": frame this as "How do we fix it?" - provide a simple, clear instruction
- "suggested_diff": unified diff snippet demonstrating the safe fix
- "blast_radius": a list of objects describing downstream impact:
    - "line": line number being changed
    - "affected_files": list of file names connected to this change
    - "impact_analysis": strict cause-and-effect narrative: "If you make this change on line X, it will affect line Y by doing Z." (No jargon)
    - "secondary_leak_check": plain-English reassurance that this fix safely prevents crashes
- "confidence": float between 0.0 and 1.0
If no error handling defects exist, return {{"findings": []}}.
"""
            result = await llm_client.generate_json(prompt, stage_name="error_handling")
            raw_items = result.get("findings", [])

            for item in raw_items:
                try:
                    finding = ReviewFinding(
                        id=item.get("id", f"ERR-{len(error_findings)+1:03d}"),
                        stage="Missing Error Handling",
                        category=CategoryType.ERROR_HANDLING,
                        file_path=item.get("file_path", chunk.file_path),
                        start_line=int(item.get("start_line", chunk.start_line)),
                        end_line=int(item.get("end_line", chunk.end_line)),
                        severity=SeverityLevel(item.get("severity", "MEDIUM").upper()),
                        cwe_id=item.get("cwe_id"),
                        title=item.get("title", "Error Handling Defect"),
                        description=item.get("description", ""),
                        recommendation=item.get("recommendation", ""),
                        suggested_diff=item.get("suggested_diff"),
                        confidence=float(item.get("confidence", 0.95))
                    )
                    error_findings.append(finding)
                except Exception as e:
                    print(f"[StageErrors] Error parsing finding: {e}")
        else:
            # Genuine Local AST Error Inspection
            ctx = static_analyzer.parse_code_context(chunk.content, chunk.file_path)
            chunk_findings = static_analyzer.analyze_error_handling(ctx)
            stage_status.logs.append(f"AST exception checker verified {chunk.file_path}: found {len(chunk_findings)} defect(s).")
            error_findings.extend(chunk_findings)

    state.findings.extend(error_findings)
    duration = time.time() - start_time

    stage_status.status = "completed"
    stage_status.completed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stage_status.duration_seconds = round(duration, 2)
    stage_status.findings_count = len(error_findings)
    stage_status.logs.append(f"Error handling audit finished in {duration:.2f}s. Identified {len(error_findings)} issue(s).")

    return state
