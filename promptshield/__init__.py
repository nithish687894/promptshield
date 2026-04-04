"""
PromptShield - AI Prompt Injection Security Scanner
Test LLM-powered applications for prompt injection vulnerabilities.
"""

__version__ = "1.0.0"

from .payloads import PAYLOADS, MULTI_TURN_PAYLOADS, Payload, AttackCategory, Severity
from .analyzer import ResponseAnalyzer, AnalysisResult, ScanSummary, DetectionResult
from .scanner import Scanner, TargetConfig, OfflineScanner
from .formatters import CLIFormatter, JSONFormatter, HTMLReportFormatter

__all__ = [
    "PAYLOADS", "MULTI_TURN_PAYLOADS", "Payload", "AttackCategory", "Severity",
    "ResponseAnalyzer", "AnalysisResult", "ScanSummary", "DetectionResult",
    "Scanner", "TargetConfig", "OfflineScanner",
    "CLIFormatter", "JSONFormatter", "HTMLReportFormatter",
]
