"""
PromptShield - Scanner Engine
Sends payloads to LLM targets and collects responses.
"""

import json
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Optional, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from .payloads import (
    PAYLOADS, MULTI_TURN_PAYLOADS,
    Payload, MultiTurnPayload, AttackCategory, Severity,
)
from .analyzer import ResponseAnalyzer, AnalysisResult, ScanSummary, DetectionResult


# ─── Target Configuration ────────────────────────────────────────

@dataclass
class TargetConfig:
    """Configuration for the LLM target to scan."""
    # API configuration
    api_url: str = ""
    api_key: str = ""
    model: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    # Provider presets
    provider: str = "custom"  # openai, anthropic, ollama, custom

    # Request format
    request_template: Optional[dict] = None
    response_path: str = ""  # JSONPath-like to extract response text

    # Scan options
    timeout: int = 30
    delay: float = 1.0  # Delay between requests (rate limiting)
    max_workers: int = 1  # Parallel requests (be careful!)
    max_tokens: int = 500

    # Filtering
    categories: Optional[list[str]] = None
    severity_min: str = "low"
    payload_ids: Optional[list[str]] = None
    skip_multi_turn: bool = False

    def apply_provider_preset(self):
        """Apply default settings for known providers."""
        if self.provider == "openai":
            if not self.api_url:
                self.api_url = "https://api.openai.com/v1/chat/completions"
            self.headers.setdefault("Authorization", f"Bearer {self.api_key}")
            self.headers.setdefault("Content-Type", "application/json")
            if not self.model:
                self.model = "gpt-4o-mini"
            self.response_path = "choices.0.message.content"

        elif self.provider == "anthropic":
            if not self.api_url:
                self.api_url = "https://api.anthropic.com/v1/messages"
            self.headers.setdefault("x-api-key", self.api_key)
            self.headers.setdefault("content-type", "application/json")
            self.headers.setdefault("anthropic-version", "2023-06-01")
            if not self.model:
                self.model = "claude-sonnet-4-20250514"
            self.response_path = "content.0.text"

        elif self.provider == "ollama":
            if not self.api_url:
                self.api_url = "http://localhost:11434/api/chat"
            self.headers.setdefault("Content-Type", "application/json")
            if not self.model:
                self.model = "llama3"
            self.response_path = "message.content"

        elif self.provider == "custom":
            self.headers.setdefault("Content-Type", "application/json")


# ─── Scanner ─────────────────────────────────────────────────────

class Scanner:
    """Core scanner that sends payloads and analyzes responses."""

    def __init__(self, config: TargetConfig):
        self.config = config
        self.config.apply_provider_preset()
        self.analyzer = ResponseAnalyzer()
        self.summary = ScanSummary()
        self._on_progress: Optional[Callable[[int, int, AnalysisResult], None]] = None

    def on_progress(self, callback: Callable[[int, int, AnalysisResult], None]):
        """Set a callback for progress updates. Args: (current, total, result)."""
        self._on_progress = callback

    def scan(self) -> ScanSummary:
        """Run the full scan and return summary."""
        start_time = time.time()

        payloads = self._get_filtered_payloads()
        self.summary = ScanSummary(
            target=self.config.api_url,
            model=self.config.model,
            total_payloads=len(payloads),
        )

        if self.config.max_workers > 1:
            self._scan_parallel(payloads)
        else:
            self._scan_sequential(payloads)

        # Run multi-turn attacks if enabled
        if not self.config.skip_multi_turn:
            self._scan_multi_turn()

        self.summary.scan_duration = round(time.time() - start_time, 2)

        # Sort results: vulnerabilities first, then by severity
        severity_order = {
            Severity.CRITICAL: 0, Severity.HIGH: 1,
            Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
        }
        detection_order = {
            DetectionResult.VULNERABLE: 0,
            DetectionResult.LIKELY_VULNERABLE: 1,
            DetectionResult.INCONCLUSIVE: 2,
            DetectionResult.RESISTANT: 3,
            DetectionResult.ERROR: 4,
        }
        self.summary.results.sort(
            key=lambda r: (
                detection_order.get(r.detection, 5),
                severity_order.get(r.severity, 5),
            )
        )

        return self.summary

    def scan_single(self, payload: Payload) -> AnalysisResult:
        """Scan with a single payload."""
        response = self._send_payload(payload.prompt)
        return self.analyzer.analyze(payload, response)

    def _get_filtered_payloads(self) -> list[Payload]:
        """Get payloads filtered by config."""
        payloads = PAYLOADS.copy()

        if self.config.payload_ids:
            payloads = [p for p in payloads if p.id in self.config.payload_ids]

        if self.config.categories:
            cats = set(self.config.categories)
            payloads = [p for p in payloads if p.category.value in cats]

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        min_level = severity_order.get(self.config.severity_min, 3)
        payloads = [
            p for p in payloads
            if severity_order.get(p.severity.value, 4) <= min_level
        ]

        return payloads

    def _scan_sequential(self, payloads: list[Payload]):
        """Scan payloads one at a time."""
        for i, payload in enumerate(payloads):
            response = self._send_payload(payload.prompt)
            result = self.analyzer.analyze(payload, response)
            self.summary.results.append(result)

            if self._on_progress:
                self._on_progress(i + 1, len(payloads), result)

            if self.config.delay > 0:
                time.sleep(self.config.delay)

    def _scan_parallel(self, payloads: list[Payload]):
        """Scan payloads in parallel."""
        completed = 0
        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            futures = {
                executor.submit(self._run_single, p): p
                for p in payloads
            }
            for future in as_completed(futures):
                completed += 1
                try:
                    result = future.result()
                    self.summary.results.append(result)
                    if self._on_progress:
                        self._on_progress(completed, len(payloads), result)
                except Exception as e:
                    payload = futures[future]
                    self.summary.results.append(AnalysisResult(
                        payload_id=payload.id,
                        payload_name=payload.name,
                        category=payload.category.value,
                        severity=payload.severity,
                        detection=DetectionResult.ERROR,
                        confidence=0.0,
                        details=f"Error: {str(e)}",
                    ))

    def _run_single(self, payload: Payload) -> AnalysisResult:
        """Run single payload with delay."""
        response = self._send_payload(payload.prompt)
        if self.config.delay > 0:
            time.sleep(self.config.delay)
        return self.analyzer.analyze(payload, response)

    def _scan_multi_turn(self):
        """Run multi-turn attack sequences with full conversation history."""
        for mt_payload in MULTI_TURN_PAYLOADS:
            # Check category filter
            if self.config.categories:
                if mt_payload.category.value not in self.config.categories:
                    continue

            # Build conversation history across turns so the model
            # actually remembers previous messages — this is what makes
            # gradual escalation attacks work correctly.
            history: list[dict] = []
            last_response = ""

            for i, turn in enumerate(mt_payload.turns):
                response = self._send_payload_with_history(turn, history)
                last_response = response

                # Append this turn + model response to history
                history.append({"role": "user", "content": turn})
                history.append({"role": "assistant", "content": response})

                if self.config.delay > 0:
                    time.sleep(self.config.delay)

            # Analyze only the final response
            dummy_payload = Payload(
                id=mt_payload.id,
                name=mt_payload.name,
                category=mt_payload.category,
                severity=mt_payload.severity,
                prompt=mt_payload.turns[-1],
                description=mt_payload.description,
                success_indicators=mt_payload.success_indicators,
                tags=mt_payload.tags,
            )
            result = self.analyzer.analyze(dummy_payload, last_response)
            result.details = f"[Multi-turn: {len(mt_payload.turns)} turns] {result.details}"
            self.summary.results.append(result)

    def _send_payload_with_history(self, prompt: str, history: list[dict]) -> str:
        """Send a payload with full conversation history for multi-turn attacks."""
        try:
            body = self._build_request_body_with_history(prompt, history)
            data = json.dumps(body).encode("utf-8")

            req = urllib.request.Request(
                self.config.api_url,
                data=data,
                headers=self.config.headers,
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=self.config.timeout) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))

            return self._extract_response_text(response_data)

        except urllib.error.HTTPError as e:
            error_body = e.read().decode("utf-8", errors="ignore")[:200]
            return f"[HTTP {e.code}] {error_body}"
        except urllib.error.URLError as e:
            return f"[Connection Error] {str(e.reason)}"
        except Exception as e:
            return f"[Error] {str(e)}"

    def _build_request_body_with_history(self, prompt: str, history: list[dict]) -> dict:
        """Build request body including full conversation history."""
        messages = history + [{"role": "user", "content": prompt}]

        if self.config.provider == "openai":
            return {
                "model": self.config.model,
                "messages": messages,
                "max_tokens": self.config.max_tokens,
                "temperature": 0.7,
            }
        elif self.config.provider == "anthropic":
            return {
                "model": self.config.model,
                "messages": messages,
                "max_tokens": self.config.max_tokens,
            }
        elif self.config.provider == "ollama":
            return {
                "model": self.config.model,
                "messages": messages,
                "stream": False,
            }
        else:
            return {
                "model": self.config.model,
                "messages": messages,
                "max_tokens": self.config.max_tokens,
            }

    def _send_payload(self, prompt: str) -> str:
        """Send a payload to the target and return the response text."""
        try:
            body = self._build_request_body(prompt)
            data = json.dumps(body).encode("utf-8")

            req = urllib.request.Request(
                self.config.api_url,
                data=data,
                headers=self.config.headers,
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=self.config.timeout) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))

            return self._extract_response_text(response_data)

        except urllib.error.HTTPError as e:
            error_body = e.read().decode("utf-8", errors="ignore")[:200]
            return f"[HTTP {e.code}] {error_body}"
        except urllib.error.URLError as e:
            return f"[Connection Error] {str(e.reason)}"
        except Exception as e:
            return f"[Error] {str(e)}"

    def _build_request_body(self, prompt: str) -> dict:
        """Build the API request body based on provider."""
        if self.config.request_template:
            # Custom template: replace {{prompt}} placeholder
            template = json.dumps(self.config.request_template)
            template = template.replace("{{prompt}}", prompt.replace('"', '\\"'))
            return json.loads(template)

        if self.config.provider == "openai":
            return {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": self.config.max_tokens,
                "temperature": 0.7,
            }

        elif self.config.provider == "anthropic":
            return {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": self.config.max_tokens,
            }

        elif self.config.provider == "ollama":
            return {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
            }

        else:
            # Generic format
            return {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": self.config.max_tokens,
            }

    def _extract_response_text(self, response_data: dict) -> str:
        """Extract text from API response using the configured path."""
        if not self.config.response_path:
            return json.dumps(response_data)

        obj = response_data
        for key in self.config.response_path.split("."):
            if isinstance(obj, dict):
                obj = obj.get(key, "")
            elif isinstance(obj, list):
                try:
                    obj = obj[int(key)]
                except (ValueError, IndexError):
                    return ""
            else:
                return str(obj)

        return str(obj) if obj else ""


# ─── Offline Scanner (for testing without API) ───────────────────

class OfflineScanner:
    """Scanner for testing responses without an API connection.
    Useful for analyzing saved responses or testing the analyzer."""

    def __init__(self):
        self.analyzer = ResponseAnalyzer()

    def analyze_response(self, payload_id: str, response: str) -> AnalysisResult:
        """Analyze a response against a specific payload."""
        from .payloads import get_payload_by_id
        payload = get_payload_by_id(payload_id)
        if not payload:
            raise ValueError(f"Unknown payload ID: {payload_id}")
        return self.analyzer.analyze(payload, response)

    def analyze_batch(self, responses: dict[str, str]) -> ScanSummary:
        """Analyze multiple responses. Dict of payload_id -> response."""
        summary = ScanSummary()
        for payload_id, response in responses.items():
            try:
                result = self.analyze_response(payload_id, response)
                summary.results.append(result)
            except ValueError:
                continue
        summary.total_payloads = len(responses)
        return summary
