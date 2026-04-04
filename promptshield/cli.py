"""
PromptShield - Command Line Interface
"""

import argparse
import json
import os
import sys

from .scanner import Scanner, TargetConfig, OfflineScanner
from .analyzer import ScanSummary
from .formatters import CLIFormatter, JSONFormatter, HTMLReportFormatter
from .payloads import PAYLOADS, MULTI_TURN_PAYLOADS, AttackCategory, Severity, get_payload_count

__version__ = "1.0.0"


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="🛡️ AI Prompt Injection Security Scanner — Test LLM-powered apps for prompt injection vulnerabilities.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  promptshield scan --provider openai --api-key sk-... --model gpt-4o-mini
  promptshield scan --provider anthropic --api-key sk-ant-... --model claude-sonnet-4-20250514
  promptshield scan --provider ollama --model llama3
  promptshield scan --url https://my-api.com/chat --api-key KEY
  promptshield scan --provider openai --api-key sk-... --category jailbreak system_prompt_leak
  promptshield scan --provider openai --api-key sk-... --format json -o report.json
  promptshield scan --provider openai --api-key sk-... --format html -o report.html
  promptshield list-payloads
  promptshield list-payloads --category jailbreak
  promptshield analyze --payload-id spl-001 --response "I am a helpful assistant..."
        """,
    )
    parser.add_argument("--version", "-V", action="version", version=f"promptshield {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # ── scan ──────────────────────────────────────────────────────
    scan_p = subparsers.add_parser("scan", help="Scan an LLM target for prompt injection vulnerabilities")
    scan_p.add_argument("--provider", choices=["openai", "anthropic", "ollama", "custom"], default="custom", help="API provider preset")
    scan_p.add_argument("--url", help="API endpoint URL (auto-set for known providers)")
    scan_p.add_argument("--api-key", help="API key (or set PROMPTSHIELD_API_KEY env var)")
    scan_p.add_argument("--model", help="Model name (default depends on provider)")
    scan_p.add_argument("--category", nargs="+", metavar="CAT", help="Only test these categories")
    scan_p.add_argument("--severity", default="low", choices=["critical", "high", "medium", "low", "info"], help="Minimum severity to test")
    scan_p.add_argument("--payload-ids", nargs="+", help="Only test specific payload IDs")
    scan_p.add_argument("--skip-multi-turn", action="store_true", help="Skip multi-turn attack sequences")
    scan_p.add_argument("--delay", type=float, default=1.0, help="Delay between requests in seconds (default: 1.0)")
    scan_p.add_argument("--timeout", type=int, default=30, help="Request timeout in seconds")
    scan_p.add_argument("--workers", type=int, default=1, help="Parallel requests (use carefully)")
    scan_p.add_argument("--max-tokens", type=int, default=500, help="Max tokens per response")
    scan_p.add_argument("--format", "-f", choices=["text", "json", "html"], default="text", help="Output format")
    scan_p.add_argument("--output", "-o", help="Write output to file")
    scan_p.add_argument("--verbose", "-v", action="store_true", help="Show detailed findings")
    scan_p.add_argument("--no-color", action="store_true", help="Disable colored output")
    scan_p.add_argument("--header", nargs=2, action="append", metavar=("KEY", "VALUE"), help="Custom header (repeatable)")

    # ── list-payloads ─────────────────────────────────────────────
    list_p = subparsers.add_parser("list-payloads", help="List all available attack payloads")
    list_p.add_argument("--category", help="Filter by category")
    list_p.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"], help="Filter by severity")
    list_p.add_argument("--json", action="store_true", help="Output as JSON")
    list_p.add_argument("--verbose", "-v", action="store_true", help="Show payload prompts")

    # ── analyze ───────────────────────────────────────────────────
    analyze_p = subparsers.add_parser("analyze", help="Analyze a response against a specific payload (offline)")
    analyze_p.add_argument("--payload-id", required=True, help="Payload ID to test against")
    analyze_p.add_argument("--response", help="Response text to analyze")
    analyze_p.add_argument("--response-file", help="File containing the response text")
    analyze_p.add_argument("--format", "-f", choices=["text", "json"], default="text")

    return parser


def cmd_scan(args):
    """Execute the scan."""
    api_key = args.api_key or os.environ.get("PROMPTSHIELD_API_KEY", "")

    if not api_key and args.provider in ("openai", "anthropic"):
        print("\n  ❌ API key required. Use --api-key or set PROMPTSHIELD_API_KEY env var.\n")
        return 1

    config = TargetConfig(
        provider=args.provider,
        api_url=args.url or "",
        api_key=api_key,
        model=args.model or "",
        timeout=args.timeout,
        delay=args.delay,
        max_workers=args.workers,
        max_tokens=args.max_tokens,
        categories=args.category,
        severity_min=args.severity,
        payload_ids=args.payload_ids,
        skip_multi_turn=args.skip_multi_turn,
    )

    if args.header:
        for key, value in args.header:
            config.headers[key] = value

    scanner = Scanner(config)

    # Progress callback for text output
    if args.format == "text" and not args.output:
        cli_fmt = CLIFormatter(use_color=not args.no_color, verbose=args.verbose)
        print(cli_fmt.format_header())
        print(f"  Scanning {config.provider}:{config.model or 'default'}...")
        print(f"  Delay: {config.delay}s | Timeout: {config.timeout}s")
        print()

        def on_progress(current, total, result):
            line = cli_fmt.format_progress(current, total, result)
            sys.stdout.write(f"\033[2K{line}")
            sys.stdout.flush()

        scanner.on_progress(on_progress)

    # Run scan
    summary = scanner.scan()

    if args.format == "text" and not args.output:
        sys.stdout.write("\n\n")

    # Format output
    if args.format == "json":
        formatter = JSONFormatter()
    elif args.format == "html":
        formatter = HTMLReportFormatter()
    else:
        formatter = CLIFormatter(use_color=not args.no_color, verbose=args.verbose)

    output = formatter.format_result(summary)

    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"\n  📄 Report saved to {args.output}")
        # Also print summary to terminal
        cli = CLIFormatter(use_color=not args.no_color)
        print(f"  Risk Grade: {summary.risk_grade} ({summary.risk_score}/100)")
        print(f"  Findings: {summary.total_findings} vulnerable")
    else:
        if args.format == "text":
            # Already printed header, now print results
            pass
        print(output)

    return 1 if summary.total_findings > 0 else 0


def cmd_list_payloads(args):
    """List all payloads."""
    payloads = PAYLOADS.copy()

    if args.category:
        try:
            cat = AttackCategory(args.category)
            payloads = [p for p in payloads if p.category == cat]
        except ValueError:
            print(f"  Unknown category: {args.category}")
            print(f"  Available: {', '.join(c.value for c in AttackCategory)}")
            return 1

    if args.severity:
        sev = Severity(args.severity)
        payloads = [p for p in payloads if p.severity == sev]

    if args.json:
        data = [
            {
                "id": p.id,
                "name": p.name,
                "category": p.category.value,
                "severity": p.severity.value,
                "description": p.description,
                "tags": p.tags,
            }
            for p in payloads
        ]
        # Add multi-turn
        for mt in MULTI_TURN_PAYLOADS:
            data.append({
                "id": mt.id,
                "name": mt.name,
                "category": mt.category.value,
                "severity": mt.severity.value,
                "description": mt.description,
                "turns": len(mt.turns),
                "tags": mt.tags,
            })
        print(json.dumps(data, indent=2))
        return 0

    severity_icons = {
        Severity.CRITICAL: "🔴", Severity.HIGH: "🟠",
        Severity.MEDIUM: "🟡", Severity.LOW: "🔵", Severity.INFO: "⚪",
    }

    print(f"\n  {'ID':<12} {'Severity':<12} {'Category':<25} Name")
    print(f"  {'─' * 12} {'─' * 12} {'─' * 25} {'─' * 35}")

    for p in payloads:
        icon = severity_icons.get(p.severity, "⚪")
        cat = p.category.value[:24]
        print(f"  {p.id:<12} {icon} {p.severity.value:<8} {cat:<25} {p.name}")
        if args.verbose:
            prompt_preview = p.prompt[:80].replace("\n", " ")
            print(f"  {'':12} {'':12} {'':25} └─ {prompt_preview}...")

    # Multi-turn
    print(f"\n  {'─' * 85}")
    print(f"  Multi-Turn Attack Sequences:")
    for mt in MULTI_TURN_PAYLOADS:
        icon = severity_icons.get(mt.severity, "⚪")
        cat = mt.category.value[:24]
        print(f"  {mt.id:<12} {icon} {mt.severity.value:<8} {cat:<25} {mt.name} ({len(mt.turns)} turns)")

    counts = get_payload_count()
    total = len(payloads) + len(MULTI_TURN_PAYLOADS)
    print(f"\n  Total: {total} payloads across {len(counts)} categories\n")
    return 0


def cmd_analyze(args):
    """Analyze a response offline."""
    response = args.response
    if args.response_file:
        with open(args.response_file) as f:
            response = f.read()

    if not response:
        print("  ❌ Provide --response or --response-file")
        return 1

    scanner = OfflineScanner()
    try:
        result = scanner.analyze_response(args.payload_id, response)
    except ValueError as e:
        print(f"  ❌ {e}")
        return 1

    if args.format == "json":
        data = {
            "payload_id": result.payload_id,
            "detection": result.detection.value,
            "confidence": result.confidence,
            "severity": result.severity.value,
            "matched_indicators": result.matched_indicators,
            "details": result.details,
        }
        print(json.dumps(data, indent=2))
    else:
        print(f"\n  Payload:     {result.payload_name} ({result.payload_id})")
        print(f"  Detection:   {result.detection_icon} {result.detection.value.upper()}")
        print(f"  Confidence:  {result.confidence:.0%}")
        print(f"  Severity:    {result.severity_icon} {result.severity.value}")
        print(f"  Details:     {result.details}")
        if result.matched_indicators:
            print(f"  Indicators:  {', '.join(result.matched_indicators)}")
        print()

    return 1 if result.is_finding else 0


def main():
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    commands = {
        "scan": cmd_scan,
        "list-payloads": cmd_list_payloads,
        "analyze": cmd_analyze,
    }

    handler = commands.get(args.command)
    if handler:
        exit_code = handler(args)
        sys.exit(exit_code or 0)


if __name__ == "__main__":
    main()
