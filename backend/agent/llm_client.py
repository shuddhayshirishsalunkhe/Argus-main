import os
import json
import re
import asyncio
from typing import Optional, Dict, Any, List
try:
    from google import genai
except ImportError:
    genai = None  # type: ignore
from backend.agent.resilience.retry import extract_and_repair_json, execute_with_retry
from backend.agent.prompts import ENGINEERING_INTELLIGENCE_LAYER
from backend import config

_PLACEHOLDER_KEYS = {"", "your_gemini_api_key", "your_api_key", "none", "null", "changeme"}


class LLMClient:
    """
    Manages LLM generation using official Google Gemini API (google-genai SDK),
    with intelligent self-healing fallback and heuristic analysis when
    offline or when no API key is configured.
    """

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        raw_key = (api_key or config.GEMINI_API_KEY or os.getenv("GEMINI_API_KEY", "") or "").strip()
        self.api_key = "" if raw_key.lower() in _PLACEHOLDER_KEYS else raw_key
        self.model = model or config.GEMINI_MODEL or "gemini-2.5-flash"
        self._client: Optional[Any] = None

        if self.api_key and genai is not None:
            try:
                self._client = genai.Client(api_key=self.api_key)
            except Exception as e:
                print(f"[LLMClient] Failed to initialize Gemini Client: {e}. Running in autonomous mode.")
                self._client = None

    @property
    def is_live_llm_enabled(self) -> bool:
        return bool(self._client and self.api_key)

    async def generate_json(self, prompt: str, stage_name: str) -> Dict[str, Any]:
        """
        Generates structured JSON output from LLM, with retry and repair logic.
        Falls back to specialized heuristic analysis if API key is absent or quota exceeded.
        """
        if self.is_live_llm_enabled and self._client:
            try:
                async def _call_gemini():
                    # Run synchronous or asynchronous genai call in executor
                    loop = asyncio.get_event_loop()
                    full_prompt = f"{ENGINEERING_INTELLIGENCE_LAYER.strip()}\n\n---\nTASK PROMPT:\n{prompt}"
                    response = await loop.run_in_executor(
                        None,
                        lambda: self._client.models.generate_content(
                            model=self.model,
                            contents=full_prompt
                        )
                    )
                    return response.text

                raw_text = await execute_with_retry(
                    _call_gemini,
                    max_retries=config.MAX_RETRIES,
                    base_delay=config.BACKOFF_FACTOR
                )
                parsed = extract_and_repair_json(raw_text)
                if parsed:
                    return parsed
            except Exception as e:
                print(f"[LLMClient] Live Gemini API call encountered error in {stage_name}: {e}. Triggering heuristic resilience.")

        # Heuristic autonomous engine fallback
        return self._heuristic_fallback_for_stage(stage_name, prompt)

    def _heuristic_fallback_for_stage(self, stage_name: str, prompt: str) -> Dict[str, Any]:
        """
        Deterministic, real static analysis fallback using Python AST and pattern scanners.
        Parses the actual code contained in the prompt, returning genuine line numbers and findings.
        """
        from backend.agent.analyzer.static_analyzer import static_analyzer

        # Extract code snippet or diff block from prompt
        code_match = re.search(r"```(?:diff)?\n(.*?)\n```", prompt, re.DOTALL)
        code_text = code_match.group(1) if code_match else prompt

        # Extract target file if indicated in prompt
        file_match = re.search(r"Target File:\s*([^\n]+)", prompt)
        file_path = file_match.group(1).strip() if file_match else "main.py"

        ctx = static_analyzer.parse_code_context(code_text, file_path)

        if "context" in stage_name.lower():
            return static_analyzer.analyze_context(ctx, "repository", "Proposed Changes")

        elif "security" in stage_name.lower():
            findings = static_analyzer.analyze_security(ctx)
            return {
                "findings": [
                    {
                        "id": f.id,
                        "file_path": f.file_path,
                        "start_line": f.start_line,
                        "end_line": f.end_line,
                        "severity": f.severity.value,
                        "cwe_id": f.cwe_id,
                        "title": f.title,
                        "description": f.description,
                        "recommendation": f.recommendation,
                        "suggested_diff": f.suggested_diff,
                        "confidence": f.confidence
                    }
                    for f in findings
                ]
            }

        elif "error" in stage_name.lower():
            findings = static_analyzer.analyze_error_handling(ctx)
            return {
                "findings": [
                    {
                        "id": f.id,
                        "file_path": f.file_path,
                        "start_line": f.start_line,
                        "end_line": f.end_line,
                        "severity": f.severity.value,
                        "cwe_id": f.cwe_id,
                        "title": f.title,
                        "description": f.description,
                        "recommendation": f.recommendation,
                        "suggested_diff": f.suggested_diff,
                        "confidence": f.confidence
                    }
                    for f in findings
                ]
            }

        elif "test" in stage_name.lower():
            tests, gaps = static_analyzer.generate_tests(ctx, [])
            return {
                "test_gap_analysis": f"Static analysis evaluated {len(ctx.functions)} function(s) across {ctx.file_path}.",
                "missing_test_scenarios": gaps,
                "generated_tests": [
                    {
                        "id": t.id,
                        "test_name": t.test_name,
                        "target_file": t.target_file,
                        "framework": t.framework,
                        "description": t.description,
                        "test_code": t.test_code
                    }
                    for t in tests
                ]
            }

        elif "synthesis" in stage_name.lower():
            return static_analyzer.synthesize_review(ctx, [], "repository", "Proposed Changes")

        return {}

