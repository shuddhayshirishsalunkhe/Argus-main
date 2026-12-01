import pytest
import asyncio
from backend.agent.resilience.chunker import DiffParserAndChunker
from backend.agent.resilience.retry import execute_with_retry, CircuitBreaker, CircuitBreakerOpenException
from backend.agent.resilience.telemetry import ResilienceTracker


def test_chunker_handles_large_diff():
    chunker = DiffParserAndChunker(max_lines_per_chunk=30)
    
    # Generate large multi-file diff
    large_diff = """diff --git a/file1.py b/file1.py
index 111..222 100644
--- a/file1.py
+++ b/file1.py
""" + "\n".join(f"+ line {i} in file1" for i in range(50)) + """
diff --git a/file2.py b/file2.py
index 333..444 100644
--- a/file2.py
+++ b/file2.py
""" + "\n".join(f"+ line {i} in file2" for i in range(50))

    chunks = chunker.partition_into_chunks(large_diff)
    assert len(chunks) > 1
    assert chunks[0].total_chunks == len(chunks)
    assert all(c.content for c in chunks)


@pytest.mark.asyncio
async def test_retry_mechanism_recovers():
    call_count = 0

    async def flaky_function():
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            raise ConnectionResetError("Transient network drop")
        return "SUCCESS"

    result = await execute_with_retry(
        flaky_function,
        max_retries=4,
        base_delay=0.01,
        backoff_factor=1.1
    )
    assert result == "SUCCESS"
    assert call_count == 3


@pytest.mark.asyncio
async def test_circuit_breaker_trips():
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout=1.0)
    
    async def failing_function():
        raise RuntimeError("Fatal downstream error")

    with pytest.raises(RuntimeError):
        await execute_with_retry(failing_function, max_retries=2, base_delay=0.01, circuit_breaker=cb)

    # Now circuit breaker should be OPEN
    assert not cb.can_execute()
    with pytest.raises(CircuitBreakerOpenException):
        await execute_with_retry(failing_function, max_retries=1, circuit_breaker=cb)


def test_resilience_tracker_metrics():
    tracker = ResilienceTracker()
    tracker.record_chunk_partition("Chunker", 3, "Partitioned into 3 chunks")
    tracker.record_retry("SecurityScan", 1, 0.2, "Timeout")
    tracker.record_recovery("SecurityScan", "Recovered on attempt 2")
    
    metrics = tracker.compute_metrics()
    assert metrics.total_retries == 1
    assert metrics.total_chunks == 3
    assert metrics.recoveries == 1
    assert metrics.resilience_score == 100.0
