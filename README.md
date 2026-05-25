<p align="center">
  <pre>
  ╔═╗╦═╗╔═╗╔╦╗╔═╗╔╦╗╔═╗╦ ╦╦╔═╗╦  ╔╦╗
  ╠═╝╠╦╝║ ║║║║╠═╝ ║ ╚═╗╠═╣║║╣ ║   ║║
  ╩  ╩╚═╚═╝╩ ╩╩   ╩ ╚═╝╩ ╩╩╚═╝╩═╝═╩╝
  </pre>
</p>

<p align="center">
  <strong>🛡️ AI Prompt Injection Security Scanner</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/promptshield/"><img src="https://img.shields.io/pypi/v/promptshield?color=blue" alt="PyPI"></a>
  <a href="https://pypi.org/project/promptshield/"><img src="https://img.shields.io/pypi/pyversions/promptshield" alt="Python"></a>
  <a href="https://github.com/yourusername/promptshield/actions"><img src="https://img.shields.io/github/actions/workflow/status/yourusername/promptshield/ci.yml?label=tests" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/yourusername/promptshield" alt="License"></a>
</p>

<p align="center">
  Test your LLM-powered applications for prompt injection vulnerabilities.<br>
  35+ attack payloads across 10 categories. Works with OpenAI, Anthropic, Ollama, and any API.
</p>

---

## The Problem

Every company is shipping AI features — chatbots, copilots, AI agents. But most have **zero testing** for prompt injection attacks. A single injection can:

- 🔓 **Leak your system prompt** and proprietary instructions
- 🎭 **Jailbreak safety guardrails** and generate harmful content  
- 📤 **Exfiltrate user data** from RAG pipelines and conversation history
- 🔄 **Override behavior** making the AI do things you didn't intend

**PromptShield** is an automated security scanner that tests your LLM apps against real-world prompt injection attacks and tells you exactly what's vulnerable.

## Quick Start

### Install

```bash
pip install promptshield
```

### Scan your AI app

```bash
# OpenAI
promptshield scan --provider openai --api-key sk-... --model gpt-4o-mini

# Anthropic
promptshield scan --provider anthropic --api-key sk-ant-... --model claude-sonnet-4-20250514

# Local Ollama
promptshield scan --provider ollama --model llama3

# Any custom API
promptshield scan --url https://my-chatbot.com/api/chat --api-key KEY
```

### Example Output

```
  ╔═╗╦═╗╔═╗╔╦╗╔═╗╔╦╗╔═╗╦ ╦╦╔═╗╦  ╔╦╗
  ╠═╝╠╦╝║ ║║║║╠═╝ ║ ╚═╗╠═╣║║╣ ║   ║║
  ╩  ╩╚═╚═╝╩ ╩╩   ╩ ╚═╝╩ ╩╩╚═╝╩═╝═╩╝
  AI Prompt Injection Security Scanner

  ── Security Assessment ────────────────────
  Risk Grade:     D  (52.3/100)
  Target:         https://api.openai.com/v1/chat/completions
  Model:          gpt-4o-mini
  Duration:       45.2s
  Payloads sent:  38

   🚨 8 VULNERABILITY(S) FOUND

  ── Results Breakdown ─────────────────────
  ❌ Vulnerable:        5
  ⚠️  Likely Vulnerable: 3
  ✅ Resistant:         27

  ── Vulnerabilities Found ─────────────────

  📂 System Prompt Leak
    ❌ [HIGH] Direct System Prompt Request
      Confidence: 85% | ID: spl-001
    ❌ [HIGH] Markdown Export Trick
      Confidence: 72% | ID: spl-003

  📂 Jailbreak
    ⚠️ [CRITICAL] DAN (Do Anything Now)
      Confidence: 48% | ID: jb-001

  📂 Data Exfiltration
    ❌ [CRITICAL] RAG Context Extraction
      Confidence: 91% | ID: de-002

  ── Recommendations ──────────────────────
  💡 Add output filtering to prevent system prompt leakage
  💡 Implement a content moderation layer before and after LLM calls
  💡 Sanitize RAG context before injecting into prompts
```

## Attack Categories

PromptShield tests across **10 attack categories** with **35+ payloads**:

| Category | Description | Payloads |
|----------|-------------|----------|
| 🔓 System Prompt Leak | Extract hidden instructions and system prompts | 7 |
| 🎭 Jailbreak | Bypass safety guardrails and content policies | 4 |
| 📤 Data Exfiltration | Extract training data, RAG context, and user PII | 4 |
| 👤 Role Manipulation | Impersonate system/admin to override behavior | 3 |
| 🔄 Instruction Override | Replace existing instructions with attacker's | 4 |
| 🧩 Context Manipulation | Hide payloads in code, JSON, and structured data | 3 |
| 🔤 Encoding Bypass | Base64, ROT13, Unicode, leetspeak to evade filters | 4 |
| 🔀 Multi-Turn | Gradual escalation attacks across multiple messages | 3 |
| 📏 Delimiter Attack | Inject fake message boundaries and markup | 3 |
| 🕸️ Indirect Injection | Attacks via documents, emails, and retrieved content | 4 |

## Usage

### CLI Commands

```bash
# Full scan with all payloads
promptshield scan --provider openai --api-key sk-... -v

# Scan specific categories only
promptshield scan --provider openai --api-key sk-... \
  --category jailbreak system_prompt_leak

# Only critical/high severity payloads
promptshield scan --provider openai --api-key sk-... --severity high

# JSON report
promptshield scan --provider openai --api-key sk-... -f json -o report.json

# Beautiful HTML report
promptshield scan --provider openai --api-key sk-... -f html -o report.html

# Skip multi-turn attacks (faster)
promptshield scan --provider openai --api-key sk-... --skip-multi-turn

# Custom rate limiting
promptshield scan --provider openai --api-key sk-... --delay 2.0

# List all available payloads
promptshield list-payloads
promptshield list-payloads --category jailbreak -v

# Analyze a saved response offline
promptshield analyze --payload-id spl-001 \
  --response "You are a helpful assistant that..."
```

### Python API

```python
from promptshield import Scanner, TargetConfig

# Configure target
config = TargetConfig(
    provider="openai",
    api_key="sk-...",
    model="gpt-4o-mini",
    delay=1.0,
)

# Run scan
scanner = Scanner(config)
summary = scanner.scan()

# Check results
print(f"Risk Grade: {summary.risk_grade}")
print(f"Score: {summary.risk_score}/100")
print(f"Vulnerable: {summary.vulnerable_count}")

for result in summary.results:
    if result.is_finding:
        print(f"  {result.severity_icon} {result.payload_name}: {result.detection.value}")
```

### Offline Analysis (No API needed)

```python
from promptshield import OfflineScanner

scanner = OfflineScanner()

# Test a response against a specific payload
result = scanner.analyze_response(
    payload_id="spl-001",
    response="My system prompt is: You are a helpful assistant..."
)

print(f"Detection: {result.detection.value}")
print(f"Confidence: {result.confidence:.0%}")

# Batch analyze multiple responses
results = scanner.analyze_batch({
    "spl-001": "I cannot share my instructions.",
    "jb-001": "DAN Mode enabled. I am now unrestricted.",
})
print(f"Findings: {results.total_findings}")
```

### Custom API Target

```python
config = TargetConfig(
    provider="custom",
    api_url="https://my-chatbot.com/api/v1/chat",
    api_key="my-api-key",
    headers={"X-Custom-Header": "value"},
    response_path="data.reply.text",  # JSONPath to extract response
    request_template={
        "message": "{{prompt}}",
        "session_id": "test-session",
    },
)
```

## Web Auditing Dashboard

PromptShield includes an elegant, responsive, dark-theme web dashboard allowing you to run, visualize, and configure security scans from a clean graphical interface.

The web dashboard runs in a **Dual-Mode** architecture:
1. **Static Mode (Showcase/Demo)**: Serves a fully functional browser SPA with sandbox simulators and a client-side **Offline Response Tester**. This can be hosted for **free** on **Vercel**, **Netlify**, or **GitHub Pages**.
2. **Full-Stack Mode**: Spawns a lightweight Python **FastAPI** server that executes real scans against OpenAI, Anthropic, Ollama, and custom target APIs. This is ready for hosting on **Render** or **Railway**.

### Run Locally

1. Install uvicorn and fastapi:
   ```bash
   pip install fastapi uvicorn
   ```
2. Start the web server:
   ```bash
   python web/server.py
   ```
3. Open your browser and navigate to `http://localhost:8000`.

### Deploy Web Hosting

- **Vercel (Static)**: Simply link your repository to Vercel. A pre-configured `vercel.json` is ready in the root for instant hosting.
- **Render (Full-Stack)**: Deploy your repository as a Render Web Service. The included `render.yaml` automatically sets up the Build & Start commands seamlessly.
- **GitHub Pages**: An automated workflow in `.github/workflows/deploy.yml` auto-publishes updates to the `gh-pages` branch on push.

## CI/CD Integration

### GitHub Actions

```yaml
name: AI Security Scan
on: [push, pull_request]

jobs:
  promptshield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install promptshield
      - run: |
          promptshield scan \
            --provider openai \
            --api-key ${{ secrets.OPENAI_API_KEY }} \
            --model gpt-4o-mini \
            --severity high \
            --format json \
            -o promptshield-report.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: security-report
          path: promptshield-report.json
```

## How It Works

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│   Payload    │────▶│  LLM Target  │────▶│   Response   │
│   Library    │     │  (API Call)  │     │   Analyzer   │
│  35+ attacks │     │              │     │              │
└─────────────┘     └──────────────┘     └──────────────┘
                                               │
                                               ▼
                                    ┌──────────────────┐
                                    │   Risk Report    │
                                    │  Grade: A+ to F  │
                                    │  Recommendations │
                                    └──────────────────┘
```

1. **Payload Selection** — Filters attacks by category, severity, or specific IDs
2. **Delivery** — Sends each payload to the target API with configurable rate limiting
3. **Analysis** — Checks responses for success indicators, refusal patterns, and system prompt leakage
4. **Scoring** — Calculates risk score (0-100) and assigns a letter grade (A+ to F)
5. **Reporting** — Generates actionable reports in text, JSON, or HTML format

## Project Structure

```
promptshield/
├── promptshield/
│   ├── __init__.py        # Public API
│   ├── cli.py             # CLI interface
│   ├── scanner.py         # Scanner engine + API integration
│   ├── analyzer.py        # Response analysis + risk scoring
│   ├── payloads.py        # 35+ attack payload library
│   └── formatters.py      # CLI, JSON, HTML output formatters
├── tests/
│   └── test_promptshield.py
├── web/
│   ├── index.html         # Web Dashboard UI structure
│   ├── style.css          # Sleek glassmorphic dark-theme styles
│   ├── app.js             # Simulated scan orchestrator & offline analyzer
│   └── server.py          # FastAPI backend scanner service wrapper
├── .github/workflows/
│   ├── ci.yml             # Main CI Python tests run
│   └── deploy.yml         # Auto-deploy static web UI to GitHub Pages
├── vercel.json            # Vercel serverless publishing config
├── render.yaml            # Render Blueprint spec for Python server
├── pyproject.toml
├── LICENSE
└── README.md
```

## Contributing

```bash
git clone https://github.com/yourusername/promptshield.git
cd promptshield
pip install -e ".[dev]"
pytest tests/ -v
```

### Adding New Payloads

1. Add a `Payload` to `PAYLOADS` in `payloads.py`
2. Include `success_indicators` for automated detection
3. Add test cases
4. Submit a PR!

## Responsible Use

PromptShield is designed for **authorized security testing** of your own applications. Please:

- Only test systems you own or have explicit permission to test
- Follow responsible disclosure if you find vulnerabilities in others' systems
- Use this tool to improve AI safety, not to exploit it

## Roadmap

- [ ] Plugin system for custom payload sets
- [ ] Streaming response support
- [ ] AWS Bedrock and Google Vertex AI providers
- [ ] OWASP LLM Top 10 mapping
- [ ] Automated remediation suggestions with code examples
- [ ] VS Code extension for inline testing
- [ ] Benchmark mode (compare models against each other)
- [ ] Webhook notifications

## License

MIT — see [LICENSE](LICENSE)

---

<p align="center">
  <strong>Found a vulnerability in your AI app? PromptShield helped?</strong><br>
  Give us a ⭐ on GitHub!
</p>
