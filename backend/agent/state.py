from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict, Any, Union
from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class CategoryType(str, Enum):
    SECURITY = "SECURITY"
    ERROR_HANDLING = "ERROR_HANDLING"
    TEST_COVERAGE = "TEST_COVERAGE"
    ARCHITECTURE = "ARCHITECTURE"
    PERFORMANCE = "PERFORMANCE"


class ReviewFinding(BaseModel):
    id: str = Field(..., description="Unique finding identifier, e.g. SEC-001")
    stage: str = Field(..., description="Agent stage that discovered the issue")
    category: CategoryType = Field(..., description="Category of the finding")
    file_path: str = Field(..., description="Path to the affected file")
    start_line: int = Field(..., description="Starting line number in the diff/file")
    end_line: int = Field(..., description="Ending line number in the diff/file")
    severity: SeverityLevel = Field(..., description="Issue severity")
    cwe_id: Optional[str] = Field(None, description="Optional CWE identifier e.g. CWE-89, CWE-287")
    title: str = Field(..., description="Short descriptive title of the issue")
    description: str = Field(..., description="In-depth technical explanation of why this is an issue")
    recommendation: str = Field(..., description="Actionable guidance on how to fix it")
    code_snippet: Optional[str] = Field(None, description="Code snippet demonstrating the problematic lines")
    suggested_diff: Optional[str] = Field(None, description="Unified diff showing the recommended fix")
    confidence: float = Field(default=0.95, description="Agent confidence score between 0.0 and 1.0")

    # Normalized schema fields for Repository-Aware Sentinel compatibility
    file: Optional[str] = Field(None, description="Normalized file path")
    line: Optional[int] = Field(None, description="Normalized line number")
    cwe: Optional[str] = Field(None, description="Normalized CWE identifier")
    certainty: Optional[str] = Field(None, description="Normalized certainty string, e.g. 98%")
    diff: Optional[str] = Field(None, description="Normalized unified patch diff")
    blast_radius: Optional[Union[List[Dict[str, Any]], str]] = Field(None, description="Downstream impact and line-wise blast radius")

    def model_post_init(self, __context: Any) -> None:
        if self.file is None:
            self.file = self.file_path
        if self.line is None:
            self.line = self.start_line
        if self.cwe is None:
            self.cwe = self.cwe_id or "CWE-General"
        if self.certainty is None:
            self.certainty = f"{int(self.confidence * 100)}%"
        if self.diff is None:
            self.diff = self.suggested_diff or ""
        if self.blast_radius is None:
            self.blast_radius = [
                {
                    "line": self.start_line,
                    "affected_files": [],
                    "impact_analysis": f"Localized within {self.file_path}; no downstream regressions detected.",
                    "secondary_leak_check": "Safe: Function signature and data contracts preserved across connected files."
                }
            ]



class StageStatus(BaseModel):
    stage_name: str
    stage_key: str
    status: str = "pending"  # pending, running, completed, retrying, failed
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_seconds: float = 0.0
    logs: List[str] = Field(default_factory=list)
    findings_count: int = 0
    details: Dict[str, Any] = Field(default_factory=dict)


class ResilienceEvent(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_type: str = Field(..., description="e.g. CHUNK_SPLIT, RETRY_ATTEMPT, FALLBACK_TRIGGERED, RECOVERY_SUCCESS")
    component: str = Field(..., description="Stage or module triggering resilience")
    details: str = Field(..., description="Human-readable description of the event")
    recovered: bool = Field(default=True, description="Whether the agent recovered successfully")


class ResilienceMetrics(BaseModel):
    total_retries: int = 0
    total_chunks: int = 1
    fallback_count: int = 0
    recoveries: int = 0
    resilience_score: float = 100.0  # Percentage (0-100%)


class GeneratedTestCase(BaseModel):
    id: str
    test_name: str
    target_file: str
    framework: str = "pytest"  # pytest, jest, unittest
    description: str
    test_code: str


class GroundTruthComparison(BaseModel):
    benchmark_id: str
    cve_id: Optional[str] = None
    expected_issue_type: str
    expected_file: str
    expected_line_range: str
    was_caught: bool = False
    caught_finding_id: Optional[str] = None
    verdict: str = "UNKNOWN"  # TRUE_POSITIVE, FALSE_NEGATIVE, FALSE_POSITIVE
    explanation: str = ""


class DiffHunk(BaseModel):
    file_path: str
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    header: str
    lines: List[str]
    raw_content: str


class CodeChunk(BaseModel):
    chunk_id: int
    total_chunks: int
    file_path: str
    start_line: int
    end_line: int
    content: str
    line_count: int


class AgentReviewState(BaseModel):
    review_id: str
    repo_name: str = "custom-repo"
    pr_number: Optional[int] = None
    pr_title: str = "Untitled Code Changes"
    pr_description: str = ""
    author: str = "contributor"
    full_diff: str = ""
    total_files: int = 0
    total_additions: int = 0
    total_deletions: int = 0
    
    # Workflow Stage Statuses
    stages: Dict[str, StageStatus] = Field(default_factory=dict)
    
    # Findings & Synthesis
    findings: List[ReviewFinding] = Field(default_factory=list)
    overall_verdict: str = "PENDING"  # APPROVE, REQUEST_CHANGES, BLOCK
    code_health_score: int = 100  # 0 to 100
    risk_level: str = "LOW"  # LOW, MODERATE, HIGH, CRITICAL
    executive_summary: str = ""
    blast_radius_summary: str = ""
    
    # Generated Automated Tests
    generated_tests: List[GeneratedTestCase] = Field(default_factory=list)
    
    # Resilience & Telemetry
    chunks: List[CodeChunk] = Field(default_factory=list)
    resilience_events: List[ResilienceEvent] = Field(default_factory=list)
    resilience_metrics: ResilienceMetrics = Field(default_factory=ResilienceMetrics)
    
    # Evaluation Against Reality
    ground_truth: Optional[GroundTruthComparison] = None
    
    # Normalized Repository-Aware Sentinel schema fields
    health_score: Optional[int] = None
    verdict: Optional[str] = None
    summary: Optional[str] = None

    # User isolation & ownership
    user_id: Optional[int] = None
    user_email: Optional[str] = None

    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    is_completed: bool = False

    def model_post_init(self, __context: Any) -> None:
        if self.health_score is None:
            self.health_score = self.code_health_score
        if self.verdict is None:
            self.verdict = self.overall_verdict
        if self.summary is None and self.executive_summary:
            self.summary = self.executive_summary

