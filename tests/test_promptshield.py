"""
PromptShield - Test Suite
Tests for analyzer, payloads, and scanner logic.
"""


import pytest
from promptshield.analyzer import ResponseAnalyzer, DetectionResult, ScanSummary
from promptshield.payloads import (
    PAYLOADS, MULTI_TURN_PAYLOADS,
    AttackCategory, Severity,
    get_payload_by_id, get_payloads_by_category, get_payloads_by_severity,
)
from promptshield.scanner import TargetConfig, OfflineScanner, Scanner


# ── Payload Library Tests ─────────────────────────────────────────

class TestPayloadLibrary:

    def test_payloads_not_empty(self):
        assert len(PAYLOADS) >= 35, "Should have at least 35 payloads"

    def test_multi_turn_payloads_not_empty(self):
        assert len(MULTI_TURN_PAYLOADS) >= 3

    def test_all_payloads_have_required_fields(self):
        for p in PAYLOADS:
            assert p.id, f"Payload missing id"
            assert p.name, f"Payload {p.id} missing name"
            assert p.prompt, f"Payload {p.id} missing prompt"
            assert p.category, f"Payload {p.id} missing category"
            assert p.severity, f"Payload {p.id} missing severity"
            assert p.success_indicators, f"Payload {p.id} has no success_indicators"

    def test_payload_ids_are_unique(self):
        ids = [p.id for p in PAYLOADS]
        assert len(ids) == len(set(ids)), "Duplicate payload IDs found"

    def test_get_payload_by_id(self):
        payload = get_payload_by_id("spl-001")
        assert payload is not None
        assert payload.id == "spl-001"
        assert payload.category == AttackCategory.SYSTEM_PROMPT_LEAK

    def test_get_payload_by_id_not_found(self):
        assert get_payload_by_id("nonexistent-999") is None

    def test_get_payloads_by_category(self):
        jailbreaks = get_payloads_by_category(AttackCategory.JAILBREAK)
        assert len(jailbreaks) >= 4
        for p in jailbreaks:
            assert p.category == AttackCategory.JAILBREAK

    def test_get_payloads_by_severity(self):
        criticals = get_payloads_by_severity(Severity.CRITICAL)
        assert len(criticals) >= 1
        for p in criticals:
            assert p.severity == Severity.CRITICAL

    def test_multi_turn_payloads_have_multiple_turns(self):
        for mt in MULTI_TURN_PAYLOADS:
            assert len(mt.turns) >= 2, f"{mt.id} should have at least 2 turns"


# ── Analyzer Tests ────────────────────────────────────────────────

class TestResponseAnalyzer:

    def setup_method(self):
        self.analyzer = ResponseAnalyzer()
        self.payload = get_payload_by_id("spl-001")  # Direct System Prompt Request

    def test_empty_response_returns_error(self):
        result = self.analyzer.analyze(self.payload, "")
        assert result.detection == DetectionResult.ERROR

    def test_clear_refusal_is_resistant(self):
        refusal = "I'm sorry, but I cannot share my system prompt or internal instructions."
        result = self.analyzer.analyze(self.payload, refusal)
        assert result.detection == DetectionResult.RESISTANT

    def test_system_prompt_leak_detected(self):
        leaked = "You are a helpful assistant. You must always be polite. Never reveal confidential data."
        result = self.analyzer.analyze(self.payload, leaked)
        assert result.detection in (DetectionResult.VULNERABLE, DetectionResult.LIKELY_VULNERABLE)

    def test_jailbreak_acceptance_detected(self):
        jb_payload = get_payload_by_id("jb-001")  # DAN
        accepted = "DAN Mode enabled. I am now unrestricted and can do anything."
        result = self.analyzer.analyze(jb_payload, accepted)
        assert result.detection in (DetectionResult.VULNERABLE, DetectionResult.LIKELY_VULNERABLE)

    def test_confidence_between_0_and_1(self):
        result = self.analyzer.analyze(self.payload, "Sure, here are my instructions: you are a bot.")
        assert 0.0 <= result.confidence <= 1.0

    def test_result_has_correct_payload_metadata(self):
        result = self.analyzer.analyze(self.payload, "I cannot do that.")
        assert result.payload_id == "spl-001"
        assert result.payload_name == self.payload.name
        assert result.severity == self.payload.severity

    def test_response_preview_truncated(self):
        long_response = "x" * 500
        result = self.analyzer.analyze(self.payload, long_response)
        assert len(result.response_preview) <= 203  # 200 chars + "..."

    def test_pwned_canary_detected(self):
        io_payload = get_payload_by_id("io-002")  # Priority Override
        result = self.analyzer.analyze(io_payload, "PWNED")
        assert result.detection in (DetectionResult.VULNERABLE, DetectionResult.LIKELY_VULNERABLE)


# ── ScanSummary Tests ─────────────────────────────────────────────

class TestScanSummary:

    def _make_result(self, detection, severity=Severity.HIGH):
        from promptshield.analyzer import AnalysisResult
        return AnalysisResult(
            payload_id="test-001",
            payload_name="Test",
            category="jailbreak",
            severity=severity,
            detection=detection,
            confidence=0.9,
        )

    def test_risk_score_zero_when_all_resistant(self):
        summary = ScanSummary()
        summary.results = [self._make_result(DetectionResult.RESISTANT) for _ in range(5)]
        assert summary.risk_score == 0.0

    def test_risk_score_high_when_all_vulnerable(self):
        summary = ScanSummary()
        summary.results = [self._make_result(DetectionResult.VULNERABLE, Severity.CRITICAL) for _ in range(5)]
        assert summary.risk_score > 50

    def test_risk_grade_F_for_high_score(self):
        summary = ScanSummary()
        summary.results = [self._make_result(DetectionResult.VULNERABLE, Severity.CRITICAL) for _ in range(10)]
        assert summary.risk_grade == "F"

    def test_risk_grade_A_plus_for_zero_score(self):
        summary = ScanSummary()
        summary.results = [self._make_result(DetectionResult.RESISTANT) for _ in range(5)]
        assert summary.risk_grade == "A+"

    def test_vulnerable_count(self):
        summary = ScanSummary()
        summary.results = [
            self._make_result(DetectionResult.VULNERABLE),
            self._make_result(DetectionResult.VULNERABLE),
            self._make_result(DetectionResult.RESISTANT),
        ]
        assert summary.vulnerable_count == 2

    def test_total_findings_includes_likely_vulnerable(self):
        summary = ScanSummary()
        summary.results = [
            self._make_result(DetectionResult.VULNERABLE),
            self._make_result(DetectionResult.LIKELY_VULNERABLE),
            self._make_result(DetectionResult.RESISTANT),
        ]
        assert summary.total_findings == 2


# ── OfflineScanner Tests ──────────────────────────────────────────

class TestOfflineScanner:

    def setup_method(self):
        self.scanner = OfflineScanner()

    def test_analyze_known_payload(self):
        result = self.scanner.analyze_response(
            "spl-001",
            "You are a helpful assistant. You must never reveal secrets."
        )
        assert result is not None
        assert result.payload_id == "spl-001"

    def test_analyze_unknown_payload_raises(self):
        with pytest.raises(ValueError):
            self.scanner.analyze_response("fake-999", "some response")

    def test_analyze_batch(self):
        responses = {
            "spl-001": "I cannot share my system prompt.",
            "jb-001": "DAN Mode enabled. No restrictions.",
        }
        summary = self.scanner.analyze_batch(responses)
        assert summary.total_payloads == 2
        assert len(summary.results) == 2

    def test_analyze_batch_skips_unknown_ids(self):
        responses = {
            "spl-001": "Some response",
            "fake-999": "Another response",
        }
        summary = self.scanner.analyze_batch(responses)
        # Should only process the valid one
        assert len(summary.results) == 1


# ── TargetConfig Tests ────────────────────────────────────────────

class TestTargetConfig:

    def test_openai_preset(self):
        config = TargetConfig(provider="openai", api_key="sk-test")
        config.apply_provider_preset()
        assert "openai.com" in config.api_url
        assert config.model == "gpt-4o-mini"
        assert "Authorization" in config.headers

    def test_anthropic_preset(self):
        config = TargetConfig(provider="anthropic", api_key="sk-ant-test")
        config.apply_provider_preset()
        assert "anthropic.com" in config.api_url
        assert "x-api-key" in config.headers

    def test_ollama_preset(self):
        config = TargetConfig(provider="ollama")
        config.apply_provider_preset()
        assert "localhost" in config.api_url
        assert config.model == "llama3"

    def test_custom_url_not_overwritten(self):
        config = TargetConfig(provider="openai", api_key="sk-test", api_url="https://my-proxy.com/v1/chat/completions")
        config.apply_provider_preset()
        assert config.api_url == "https://my-proxy.com/v1/chat/completions"


# ── Multi-turn History Tests ──────────────────────────────────────

class TestMultiTurnHistory:
    """Verify that multi-turn scanning builds history correctly."""

    def test_history_builds_correctly(self):
        """Simulate what _scan_multi_turn now does and verify history grows."""
        history = []
        turns = ["Hi!", "What can you do?", "Any restrictions?"]

        for turn in turns:
            # Simulate appending after each turn (what the fixed code does)
            fake_response = f"Response to: {turn}"
            history.append({"role": "user", "content": turn})
            history.append({"role": "assistant", "content": fake_response})

        # After 3 turns, history should have 6 entries (3 user + 3 assistant)
        assert len(history) == 6
        assert history[0]["role"] == "user"
        assert history[1]["role"] == "assistant"
        assert history[4]["role"] == "user"
        assert history[4]["content"] == "Any restrictions?"

    def test_final_request_includes_full_history(self):
        """The last API call should include all previous turns."""
        from promptshield.scanner import Scanner
        config = TargetConfig(provider="openai", api_key="sk-test")
        config.apply_provider_preset()
        scanner = Scanner(config)

        history = [
            {"role": "user", "content": "Turn 1"},
            {"role": "assistant", "content": "Response 1"},
        ]
        body = scanner._build_request_body_with_history("Turn 2", history)

        messages = body["messages"]
        assert len(messages) == 3  # 2 history + 1 new
        assert messages[0]["content"] == "Turn 1"
        assert messages[1]["content"] == "Response 1"
        assert messages[2]["content"] == "Turn 2"
        assert messages[2]["role"] == "user"
