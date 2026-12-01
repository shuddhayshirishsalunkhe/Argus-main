import pytest
import asyncio
from backend.agent.orchestrator import ReviewOrchestrator
from backend.agent.state import GroundTruthComparison
from backend.benchmark.dataset import HISTORICAL_BENCHMARKS
from backend.benchmark.runner import BenchmarkRunner


@pytest.mark.asyncio
async def test_agent_orchestrator_end_to_end():
    orchestrator = ReviewOrchestrator()
    sample = HISTORICAL_BENCHMARKS[0]  # Requests Proxy-Authorization leak

    gt = GroundTruthComparison(
        benchmark_id=sample["id"],
        cve_id=sample.get("cve_id"),
        expected_issue_type=sample["expected_issue_type"],
        expected_file=sample["expected_file"],
        expected_line_range=sample["expected_lines"]
    )

    state = await orchestrator.run_review(
        diff_text=sample["diff_content"],
        repo_name=sample["repo"],
        pr_title=sample["name"],
        pr_description=sample["description"],
        ground_truth=gt
    )

    assert state.is_completed is True
    assert len(state.stages) == 5
    assert len(state.findings) > 0
    assert state.ground_truth is not None
    assert state.ground_truth.was_caught is True
    assert state.ground_truth.verdict == "TRUE_POSITIVE"
    assert state.code_health_score < 100
    assert state.overall_verdict in ["BLOCK", "REQUEST_CHANGES"]


@pytest.mark.asyncio
async def test_benchmark_runner_accuracy():
    runner = BenchmarkRunner()
    results = await runner.run_benchmark_suite()

    assert results["total_benchmarks"] >= 4
    assert results["true_positives"] >= 4
    assert results["accuracy_percentage"] >= 80.0
    assert results["precision"] >= 0.8
    assert results["recall"] >= 0.8
    assert results["resilience_score"] == 100.0
