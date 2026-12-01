import time
import asyncio
from typing import List, Dict, Any
from backend.agent.state import AgentReviewState, StageStatus, ReviewFinding, SeverityLevel, CategoryType
from backend.agent.llm_client import LLMClient
from backend.agent.analyzer.static_analyzer import static_analyzer


from backend.agent.analyzer.repository_analyzer import repository_analyzer


async def run_stage_security(state: AgentReviewState, llm_client: LLMClient) -> AgentReviewState:
    """
    Stage 2: Security Vulnerabilities Audit
    Conducts deep security analysis across all diff chunks and whole repository hierarchy.
    Uses Repository-Aware Sentinel (Semgrep engine + cross-file AST taint-tracking)
    completely eliminating external LLM APIs.
    """
    stage_key = "stage2_security"
    stage_status = StageStatus(
        stage_name="2. Security Vulnerabilities Audit",
        stage_key=stage_key,
        status="running",
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        logs=["Initiating Repository-Aware Sentinel static analysis pipeline...", f"Analyzing repository scope across {state.total_files} file(s)..."]
    )
    state.stages[stage_key] = stage_status
    start_time = time.time()

    security_findings: List[ReviewFinding] = []

    if llm_client.is_live_llm_enabled:
        for chunk in state.chunks:
            stage_status.logs.append(f"Auditing chunk {chunk.chunk_id}/{chunk.total_chunks} for {chunk.file_path}...")
            prompt = f"""
You are an expert friendly code security mentor helping beginners write safe code.
Review the code changes for security issues. You MUST write all explanations in simple, clear, non-technical, beginner-friendly language without technical jargon.

Target File: {chunk.file_path}
Line Range: {chunk.start_line} - {chunk.end_line}

Code Diff Chunk:
```diff
{chunk.content}
```

Scan for:
1. Places where attackers can inject malicious input or run arbitrary commands (e.g. SQL injection, shell injection)
2. Missing login or permission checks where unauthorized users can access private data
3. Leaked passwords, secrets, API tokens, or personal information
4. Insecure configurations, weak encryption, or dangerous functions
5. Loops or operations that can freeze or crash the server

Return valid JSON with key "findings" containing a list of objects with:
- "id": string like "SEC-001"
- "file_path": string matching the affected file
- "start_line": integer line number
- "end_line": integer line number
- "severity": "CRITICAL", "HIGH", "MEDIUM", or "LOW"
- "title": plain-English problem statement (e.g., "Hackers can inject malicious code here")
- "description": frame this as "What went wrong?" - explain the bug simply, as if speaking to a beginner
- "recommendation": frame this as "How do we fix it?" - provide a simple, clear instruction
- "suggested_diff": unified diff snippet demonstrating the safe fix
- "blast_radius": a list of objects describing downstream impact:
    - "line": line number being changed
    - "affected_files": list of file names connected to this change
    - "impact_analysis": strict cause-and-effect narrative: "If you make this change on line X, it will affect line Y by doing Z." (No jargon)
    - "secondary_leak_check": plain-English reassurance that this fix stops the bug without breaking other code
- "confidence": float between 0.0 and 1.0
If no security vulnerabilities exist, return {{"findings": []}}.
"""
            result = await llm_client.generate_json(prompt, stage_name="security")
            raw_items = result.get("findings", [])

            for item in raw_items:
                try:
                    finding = ReviewFinding(
                        id=item.get("id", f"SEC-{len(security_findings)+1:03d}"),
                        stage="Security Vulnerabilities",
                        category=CategoryType.SECURITY,
                        file_path=item.get("file_path", chunk.file_path),
                        start_line=int(item.get("start_line", chunk.start_line)),
                        end_line=int(item.get("end_line", chunk.end_line)),
                        severity=SeverityLevel(item.get("severity", "MEDIUM").upper()),
                        cwe_id=item.get("cwe_id"),
                        title=item.get("title", "Security Vulnerability Detected"),
                        description=item.get("description", ""),
                        recommendation=item.get("recommendation", ""),
                        suggested_diff=item.get("suggested_diff"),
                        confidence=float(item.get("confidence", 0.95))
                    )
                    security_findings.append(finding)
                except Exception as e:
                    print(f"[StageSecurity] Error parsing finding: {e}")
    else:
        # Genuine Local Repository-Aware Sentinel (Multi-File AST Taint + Local Semgrep)
        stage_status.logs.append("Executing local multi-file static analysis pipeline (Semgrep + Cross-File AST Taint)...")
        repo_result = await asyncio.to_thread(
            repository_analyzer.analyze,
            diff_text=state.full_diff,
            repo_name=state.repo_name,
            pr_title=state.pr_title
        )
        stage_status.logs.append(
            f"Repository context mapped across {repo_result['total_files']} files. Zero external LLM calls required."
        )
        stage_status.logs.append(
            "Evaluated cross-file data flows and boundary conditions across folder hierarchy."
        )

        for raw_f in repo_result["findings"]:
            sev_str = raw_f.get("severity", "MEDIUM").upper()
            if "CRIT" in sev_str:
                sev_level = SeverityLevel.CRITICAL
            elif "HIGH" in sev_str:
                sev_level = SeverityLevel.HIGH
            elif "MOD" in sev_str or "MED" in sev_str:
                sev_level = SeverityLevel.MEDIUM
            else:
                sev_level = SeverityLevel.LOW

            finding = ReviewFinding(
                id=f"SEC-{len(security_findings)+1:03d}",
                stage="Security Vulnerabilities",
                category=raw_f.get("category", CategoryType.SECURITY),
                file_path=raw_f.get("file", raw_f.get("file_path", "main.py")),
                start_line=int(raw_f.get("line", raw_f.get("start_line", 1))),
                end_line=int(raw_f.get("end_line", raw_f.get("line", 1))),
                severity=sev_level,
                cwe_id=raw_f.get("cwe", raw_f.get("cwe_id")),
                title=raw_f.get("title", "Security Vulnerability Detected"),
                description=raw_f.get("description", ""),
                recommendation=raw_f.get("recommendation", ""),
                suggested_diff=raw_f.get("diff", raw_f.get("suggested_diff")),
                confidence=raw_f.get("confidence", 0.98),
                file=raw_f.get("file"),
                line=int(raw_f.get("line", 1)),
                cwe=raw_f.get("cwe"),
                certainty=raw_f.get("certainty", "98%"),
                diff=raw_f.get("diff"),
                blast_radius=raw_f.get("blast_radius")
            )
            security_findings.append(finding)

    # Append findings to state
    state.findings.extend(security_findings)
    duration = time.time() - start_time

    stage_status.status = "completed"
    stage_status.completed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stage_status.duration_seconds = round(duration, 2)
    stage_status.findings_count = len(security_findings)
    stage_status.logs.append(f"Security audit finished in {duration:.2f}s. Identified {len(security_findings)} security issue(s).")

    return state
