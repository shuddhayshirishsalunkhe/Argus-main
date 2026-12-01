import asyncio
import inspect
import json
import random
import re
from typing import Callable, Any, Optional, Dict
from datetime import datetime


class CircuitBreakerOpenException(Exception):
    pass


class CircuitBreaker:
    """
    Prevents cascading system failure by short-circuiting calls
    if consecutive failure rate exceeds threshold.
    """

    def __init__(self, failure_threshold: int = 4, recovery_timeout: float = 30.0):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.failure_count = 0
        self.last_failure_time: Optional[float] = None
        self.state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN

    def record_success(self):
        self.failure_count = 0
        self.state = "CLOSED"

    def record_failure(self):
        self.failure_count += 1
        self.last_failure_time = asyncio.get_event_loop().time()
        if self.failure_count >= self.failure_threshold:
            self.state = "OPEN"

    def can_execute(self) -> bool:
        if self.state == "CLOSED":
            return True
        if self.state == "OPEN":
            now = asyncio.get_event_loop().time()
            if self.last_failure_time and (now - self.last_failure_time > self.recovery_timeout):
                self.state = "HALF_OPEN"
                return True
            return False
        return True  # HALF_OPEN


async def execute_with_retry(
    func: Callable[..., Any],
    *args,
    max_retries: int = 3,
    base_delay: float = 1.0,
    backoff_factor: float = 1.5,
    circuit_breaker: Optional[CircuitBreaker] = None,
    on_retry_callback: Optional[Callable[[int, Exception, float], Any]] = None,
    **kwargs
) -> Any:
    """
    Executes an async or sync function with exponential backoff and randomized jitter.
    Tracks circuit breaker state and invokes retry callback for resilience telemetry.
    """
    if circuit_breaker and not circuit_breaker.can_execute():
        raise CircuitBreakerOpenException("Circuit breaker is currently OPEN due to repeated errors.")

    last_exception = None
    for attempt in range(1, max_retries + 1):
        try:
            if inspect.iscoroutinefunction(func):
                result = await func(*args, **kwargs)
            else:
                result = func(*args, **kwargs)

            if circuit_breaker:
                circuit_breaker.record_success()
            return result

        except Exception as e:
            last_exception = e
            if circuit_breaker:
                circuit_breaker.record_failure()

            if attempt == max_retries:
                break

            # Calculate exponential backoff with jitter
            jitter = random.uniform(0.1, 0.4)
            delay = (base_delay * (backoff_factor ** (attempt - 1))) + jitter

            if on_retry_callback:
                try:
                    cb = on_retry_callback(attempt, e, delay)
                    if asyncio.iscoroutine(cb):
                        await cb
                except Exception:
                    pass

            await asyncio.sleep(delay)

    raise last_exception


def extract_and_repair_json(raw_text: str) -> Dict[str, Any]:
    """
    Extracts and repairs JSON from LLM markdown formatting or truncated output.
    """
    cleaned = raw_text.strip()
    
    # Remove markdown code blocks ```json ... ```
    if "```json" in cleaned:
        cleaned = cleaned.split("```json", 1)[1]
        if "```" in cleaned:
            cleaned = cleaned.rsplit("```", 1)[0]
    elif "```" in cleaned:
        cleaned = cleaned.split("```", 1)[1]
        if "```" in cleaned:
            cleaned = cleaned.rsplit("```", 1)[0]
            
    cleaned = cleaned.strip()

    # Direct JSON parse attempt
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    # Regex search for first { and last }
    match = re.search(r'(\{[\s\S]*\})', cleaned)
    if match:
        candidate = match.group(1)
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            # Common repair: replace trailing commas before } or ]
            repaired = re.sub(r',\s*([\}\]])', r'\1', candidate)
            try:
                return json.loads(repaired)
            except json.JSONDecodeError:
                pass

    # Fallback default structure
    return {}
