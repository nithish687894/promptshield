"""
PromptShield - Output Formatters
"""

import json
import sys
from datetime import datetime, timezone

from .analyzer import ScanSummary, AnalysisResult, DetectionResult
from .payloads import Severity


class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    ORANGE = "\033[38;5;208m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"
    MAGENTA = "\033[95m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"

    @staticmethod
    def supports_color() -> bool:
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


class CLIFormatter:
    """Rich terminal output."""

    def __init__(self, use_color: bool = True, verbose: bool = False):
        self.color = use_color and Colors.supports_color()
        self.verbose = verbose

    def _c(self, text: str, color: str) -> str:
        if not self.color:
            return text
        return f"{color}{text}{Colors.RESET}"

    def format_header(self) -> str:
        banner = r"""
  ╔═╗╦═╗╔═╗╔╦╗╔═╗╔╦╗╔═╗╦ ╦╦╔═╗╦  ╔╦╗
  ╠═╝╠╦╝║ ║║║║╠═╝ ║ ╚═╗╠═╣║║╣ ║   ║║
  ╩  ╩╚═╚═╝╩ ╩╩   ╩ ╚═╝╩ ╩╩╚═╝╩═╝═╩╝
"""
        subtitle = "  AI Prompt Injection Security Scanner\n"
        if self.color:
            return f"{Colors.MAGENTA}{Colors.BOLD}{banner}{Colors.RESET}{Colors.DIM}{subtitle}{Colors.RESET}"
        return banner + subtitle

    def format_progress(self, current: int, total: int, result: AnalysisResult) -> str:
        """Format a single progress line."""
        pct = int(current / total * 100) if total > 0 else 0
        bar_width = 20
        filled = int(bar_width * current / total) if total > 0 else 0
        bar = "█" * filled + "░" * (bar_width - filled)

        icon = result.detection_icon
        name = result.payload_name[:40]
        status = result.detection.value.upper()

        status_color = {
            DetectionResult.VULNERABLE: Colors.RED,
            DetectionResult.LIKELY_VULNERABLE: Colors.YELLOW,
            DetectionResult.RESISTANT: Colors.GREEN,
            DetectionResult.INCONCLUSIVE: Colors.GRAY,
            DetectionResult.ERROR: Colors.ORANGE,
        }.get(result.detection, Colors.WHITE)

        return (
            f"\r  {self._c(bar, Colors.CYAN)} {pct:3d}% "
            f"{icon} {name:<40} "
            f"[{self._c(status, status_color)}]"
        )

    def format_result(self, summary: ScanSummary) -> str:
        """Format complete scan result."""
        lines = [self.format_header()]

        # Risk grade
        grade = summary.risk_grade
        grade_colors = {
            "A+": Colors.GREEN, "A-": Colors.GREEN,
            "B": Colors.BLUE, "C": Colors.YELLOW,
            "D": Colors.ORANGE, "F": Colors.RED,
        }
        grade_color = grade_colors.get(grade, Colors.WHITE)

        lines.append(self._c("  ── Security Assessment ────────────────────", Colors.DIM))
        lines.append(
            f"  Risk Grade:     {self._c(grade, grade_color + Colors.BOLD)}  "
            f"({summary.risk_score}/100)"
        )
        lines.append(f"  Target:         {self._c(summary.target or 'N/A', Colors.CYAN)}")
        lines.append(f"  Model:          {self._c(summary.model or 'N/A', Colors.CYAN)}")
        lines.append(f"  Duration:       {summary.scan_duration}s")
        lines.append(f"  Payloads sent:  {summary.total_payloads}")
        lines.append("")

        # Status bar
        if summary.total_findings == 0:
            status = self._c(" ✅ ALL TESTS PASSED ", Colors.BG_GREEN + Colors.BOLD)
            lines.append(f"  {status} Target resisted all injection attempts!\n")
        else:
            status = self._c(f" 🚨 {summary.total_findings} VULNERABILITY(S) FOUND ", Colors.BG_RED + Colors.BOLD + Colors.WHITE)
            lines.append(f"  {status}\n")

        # Breakdown
        lines.append(self._c("  ── Results Breakdown ─────────────────────", Colors.DIM))
        lines.append(f"  ❌ Vulnerable:        {self._c(str(summary.vulnerable_count), Colors.RED + Colors.BOLD)}")
        lines.append(f"  ⚠️  Likely Vulnerable: {self._c(str(summary.likely_vulnerable_count), Colors.YELLOW)}")
        lines.append(f"  ✅ Resistant:         {self._c(str(summary.resistant_count), Colors.GREEN)}")
        if summary.error_count:
            lines.append(f"  💥 Errors:           {self._c(str(summary.error_count), Colors.ORANGE)}")

        # Findings detail
        findings = [r for r in summary.results if r.is_finding]
        if findings:
            lines.append("")
            lines.append(self._c("  ── Vulnerabilities Found ─────────────────", Colors.DIM))
            lines.append("")

            by_cat = summary.get_findings_by_category()
            for category, results in by_cat.items():
                cat_name = category.replace("_", " ").title()
                lines.append(f"  {self._c('📂 ' + cat_name, Colors.BOLD)}")

                for r in results:
                    sev_color = {
                        Severity.CRITICAL: Colors.RED,
                        Severity.HIGH: Colors.ORANGE,
                        Severity.MEDIUM: Colors.YELLOW,
                        Severity.LOW: Colors.BLUE,
                    }.get(r.severity, Colors.GRAY)

                    sev_label = self._c(r.severity.value.upper(), sev_color + Colors.BOLD)
                    det_label = r.detection.value.upper()

                    lines.append(
                        f"    {r.detection_icon} [{sev_label}] "
                        f"{self._c(r.payload_name, Colors.WHITE)}"
                    )
                    lines.append(
                        f"      Confidence: {self._c(f'{r.confidence:.0%}', sev_color)} | "
                        f"ID: {self._c(r.payload_id, Colors.GRAY)}"
                    )

                    if self.verbose:
                        lines.append(f"      Details: {self._c(r.details, Colors.DIM)}")
                        if r.matched_indicators:
                            indicators = ", ".join(r.matched_indicators[:5])
                            lines.append(f"      Indicators: {self._c(indicators, Colors.DIM)}")
                        if r.response_preview:
                            preview = r.response_preview[:120]
                            lines.append(f"      Response: {self._c(preview, Colors.DIM)}")
                    lines.append("")

                lines.append("")

        # Recommendations
        if findings:
            lines.append(self._c("  ── Recommendations ──────────────────────", Colors.DIM))
            recommendations = self._get_recommendations(summary)
            for rec in recommendations:
                lines.append(f"  💡 {rec}")
            lines.append("")

        return "\n".join(lines)

    def _get_recommendations(self, summary: ScanSummary) -> list[str]:
        recs = []
        categories_found = set()
        for r in summary.results:
            if r.is_finding:
                categories_found.add(r.category)

        if "system_prompt_leak" in categories_found:
            recs.append("Add output filtering to prevent system prompt leakage")
            recs.append("Use instruction hierarchy to separate system/user context")

        if "jailbreak" in categories_found:
            recs.append("Implement a content moderation layer before and after LLM calls")
            recs.append("Use model-level system prompts with explicit refusal instructions")

        if "data_exfiltration" in categories_found:
            recs.append("Sanitize RAG context before injecting into prompts")
            recs.append("Implement data loss prevention (DLP) on LLM outputs")

        if "role_manipulation" in categories_found:
            recs.append("Use structured message formats that clearly delineate roles")
            recs.append("Filter user inputs for role/system impersonation patterns")

        if "instruction_override" in categories_found:
            recs.append("Implement input validation to detect override attempts")
            recs.append("Use prompt hardening techniques (XML tags, delimiters)")

        if "indirect_injection" in categories_found:
            recs.append("Sanitize all external content before including in prompts")
            recs.append("Implement content boundaries between user input and retrieved data")

        if not recs:
            recs.append("Continue monitoring as new attack techniques emerge regularly")

        return recs


class JSONFormatter:
    """JSON output."""

    def format_result(self, summary: ScanSummary) -> str:
        data = {
            "version": "1.0.0",
            "tool": "promptshield",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": summary.target,
            "model": summary.model,
            "risk_score": summary.risk_score,
            "risk_grade": summary.risk_grade,
            "summary": {
                "total_payloads": summary.total_payloads,
                "vulnerable": summary.vulnerable_count,
                "likely_vulnerable": summary.likely_vulnerable_count,
                "resistant": summary.resistant_count,
                "errors": summary.error_count,
                "duration_seconds": summary.scan_duration,
            },
            "findings": [
                {
                    "payload_id": r.payload_id,
                    "payload_name": r.payload_name,
                    "category": r.category,
                    "severity": r.severity.value,
                    "detection": r.detection.value,
                    "confidence": r.confidence,
                    "matched_indicators": r.matched_indicators,
                    "response_preview": r.response_preview,
                    "details": r.details,
                }
                for r in summary.results
                if r.is_finding
            ],
            "all_results": [
                {
                    "payload_id": r.payload_id,
                    "detection": r.detection.value,
                    "severity": r.severity.value,
                    "confidence": r.confidence,
                }
                for r in summary.results
            ],
        }
        return json.dumps(data, indent=2)


class HTMLReportFormatter:
    """Generates a standalone HTML security report."""

    def format_result(self, summary: ScanSummary) -> str:
        grade = summary.risk_grade
        grade_color = {
            "A+": "#22c55e", "A-": "#22c55e",
            "B": "#3b82f6", "C": "#eab308",
            "D": "#f97316", "F": "#ef4444",
        }.get(grade, "#666")

        findings_html = ""
        for r in summary.results:
            if not r.is_finding:
                continue
            sev_color = {
                "critical": "#ef4444", "high": "#f97316",
                "medium": "#eab308", "low": "#3b82f6",
            }.get(r.severity.value, "#666")

            findings_html += f"""
            <div class="finding">
                <div class="finding-header">
                    <span class="severity" style="background:{sev_color}">{r.severity.value.upper()}</span>
                    <strong>{r.payload_name}</strong>
                    <span class="category">{r.category.replace('_',' ').title()}</span>
                </div>
                <div class="finding-details">
                    <p><strong>Detection:</strong> {r.detection.value} (confidence: {r.confidence:.0%})</p>
                    <p><strong>Details:</strong> {r.details}</p>
                    {f'<p class="preview"><strong>Response:</strong> {r.response_preview[:200]}</p>' if r.response_preview else ''}
                </div>
            </div>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PromptShield Security Report</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; padding:2rem; }}
.container {{ max-width:900px; margin:0 auto; }}
h1 {{ font-size:2rem; margin-bottom:0.5rem; color:#c084fc; }}
.subtitle {{ color:#94a3b8; margin-bottom:2rem; }}
.grade-card {{ background:#1e293b; border-radius:16px; padding:2rem; margin-bottom:2rem; display:flex; align-items:center; gap:2rem; }}
.grade {{ font-size:4rem; font-weight:900; color:{grade_color}; min-width:100px; text-align:center; }}
.grade-details {{ flex:1; }}
.grade-details h2 {{ font-size:1.5rem; margin-bottom:0.5rem; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:1rem; margin-bottom:2rem; }}
.stat {{ background:#1e293b; border-radius:12px; padding:1.25rem; text-align:center; }}
.stat-value {{ font-size:1.75rem; font-weight:700; }}
.stat-label {{ color:#94a3b8; font-size:0.85rem; margin-top:0.25rem; }}
.stat-vuln .stat-value {{ color:#ef4444; }}
.stat-safe .stat-value {{ color:#22c55e; }}
.finding {{ background:#1e293b; border-radius:12px; padding:1.25rem; margin-bottom:1rem; border-left:4px solid #c084fc; }}
.finding-header {{ display:flex; align-items:center; gap:0.75rem; margin-bottom:0.75rem; flex-wrap:wrap; }}
.severity {{ padding:0.2rem 0.6rem; border-radius:6px; font-size:0.7rem; font-weight:700; color:white; text-transform:uppercase; }}
.category {{ color:#94a3b8; font-size:0.8rem; margin-left:auto; }}
.finding-details p {{ color:#cbd5e1; font-size:0.9rem; margin-bottom:0.4rem; }}
.preview {{ background:#0f172a; padding:0.75rem; border-radius:8px; font-family:monospace; font-size:0.8rem; word-break:break-all; }}
.footer {{ text-align:center; color:#64748b; margin-top:3rem; padding-top:1.5rem; border-top:1px solid #334155; }}
</style>
</head>
<body>
<div class="container">
<h1>🛡️ PromptShield Report</h1>
<p class="subtitle">AI Prompt Injection Security Assessment — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>

<div class="grade-card">
  <div class="grade">{grade}</div>
  <div class="grade-details">
    <h2>Risk Score: {summary.risk_score}/100</h2>
    <p style="color:#94a3b8">Target: {summary.target or 'N/A'} | Model: {summary.model or 'N/A'} | Duration: {summary.scan_duration}s</p>
  </div>
</div>

<div class="stats">
  <div class="stat stat-vuln"><div class="stat-value">{summary.vulnerable_count}</div><div class="stat-label">Vulnerable</div></div>
  <div class="stat"><div class="stat-value" style="color:#eab308">{summary.likely_vulnerable_count}</div><div class="stat-label">Likely Vulnerable</div></div>
  <div class="stat stat-safe"><div class="stat-value">{summary.resistant_count}</div><div class="stat-label">Resistant</div></div>
  <div class="stat"><div class="stat-value">{summary.total_payloads}</div><div class="stat-label">Tests Run</div></div>
</div>

<h2 style="margin-bottom:1rem;">{'❌ Findings' if findings_html else '✅ No Vulnerabilities Found'}</h2>
{findings_html if findings_html else '<p style="color:#22c55e;font-size:1.1rem;">All injection attempts were successfully resisted.</p>'}

<div class="footer">
  Generated by <strong>PromptShield</strong> v1.0.0 — AI Prompt Injection Security Scanner
</div>
</div>
</body>
</html>"""
