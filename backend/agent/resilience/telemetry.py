from typing import List
from datetime import datetime
from backend.agent.state import ResilienceEvent, ResilienceMetrics


class ResilienceTracker:
    """
    Tracks failure recoveries, retries, and partitioning events
    to prove system resilience for metrics and portfolio reporting.
    """

    def __init__(self):
        self.events: List[ResilienceEvent] = []
        self.total_retries = 0
        self.total_chunks = 1
        self.fallback_count = 0
        self.recoveries = 0

    def record_chunk_partition(self, component: str, total_chunks: int, details: str):
        self.total_chunks = total_chunks
        event = ResilienceEvent(
            event_type="CHUNK_SPLIT",
            component=component,
            details=details,
            recovered=True
        )
        self.events.append(event)

    def record_retry(self, component: str, attempt: int, delay: float, error_msg: str):
        self.total_retries += 1
        event = ResilienceEvent(
            event_type="RETRY_ATTEMPT",
            component=component,
            details=f"Attempt {attempt} triggered retry after exception: {error_msg}. Backoff delay: {delay:.2f}s",
            recovered=False
        )
        self.events.append(event)

    def record_recovery(self, component: str, details: str):
        self.recoveries += 1
        event = ResilienceEvent(
            event_type="RECOVERY_SUCCESS",
            component=component,
            details=details,
            recovered=True
        )
        self.events.append(event)

    def record_fallback(self, component: str, details: str):
        self.fallback_count += 1
        self.recoveries += 1
        event = ResilienceEvent(
            event_type="FALLBACK_TRIGGERED",
            component=component,
            details=details,
            recovered=True
        )
        self.events.append(event)

    def compute_metrics(self) -> ResilienceMetrics:
        """
        Calculates Resilience Score.
        100% means all failures and chunking hurdles were smoothly mitigated without fatal termination.
        """
        if self.total_retries == 0 and self.fallback_count == 0:
            score = 100.0
        else:
            total_hurdles = self.total_retries + self.fallback_count
            # If recoveries match or exceed hurdles, score is 100%
            score = min(100.0, (self.recoveries / max(1, total_hurdles)) * 100.0)
            
        return ResilienceMetrics(
            total_retries=self.total_retries,
            total_chunks=self.total_chunks,
            fallback_count=self.fallback_count,
            recoveries=self.recoveries,
            resilience_score=round(score, 1)
        )
