# PixelGuard

**Deterministic OS-level firewall and MCP proxy for real-time computer-use agents.**

PixelGuard sits between an AI agent (such as Opensky, Freefall, localdive, or any MCP desktop agent) and a computer-use MCP server. Every mouse, keyboard, and shell tool call is intercepted, enriched with live OS accessibility context at `(x, y)`, and evaluated against a local `policy.yaml` in **<20ms**—with zero LLM calls in the critical path.

Because enforcement happens deterministically at the OS accessibility layer, visual prompt injections on screen cannot bypass your guardrails.

---

## Architecture

```text
┌───────────────────────────┐
│   Computer-Use AI Agent   │
│ (Opensky / Freefall / MCP)│
└─────────────┬─────────────┘
              │ MCP (stdio)
              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    PixelGuard MCP Proxy                         │
│                                                                 │
│  1. Intercept Tool Call (click / type_text / hotkey / shell)    │
│           │                                                     │
│           ▼                                                     │
│  2. OS Context Resolver (macOS AXUIElement + NSWorkspace)       │
│     -> app, window_title, element_role, element_label, domain   │
│           │                                                     │
│           ▼                                                     │
│  3. Deterministic Policy Engine (policy.yaml, pre-compiled)     │
│     ├─ ALLOW ──────────────────────────────────────────┐        │
│     ├─ DENY  ──► Structured Error to Agent             │        │
│     └─ REQUIRE_APPROVAL                                │        │
│           │                                            │        │
│           ▼                                            │        │
│  4. Native Approval Gate (Enter = Approve / Esc = Deny │        │
│     15s auto-deny timeout)                             │        │
│           │                                            ▼        │
│  5. Append Audit Record (~/.pixelguard/audit.jsonl)    │        │
└────────────────────────────────────────────────────────┼────────┘
                                                         │ Allowed
                                                         ▼
                                    ┌─────────────────────────────┐
                                    │ Downstream Computer-Use MCP │
                                    │   Server / OS Executor      │
                                    └─────────────────────────────┘
```

---

## Directory Structure

```text
.
├── pyproject.toml
├── policy.yaml                      # Default high-risk security policy
├── src/pixelguard/
│   ├── __init__.py
│   ├── models.py                    # Pydantic v2 schemas (ActionContext, PolicyConfig, AuditRecord)
│   ├── context/
│   │   ├── __init__.py              # ContextResolver factory
│   │   ├── base.py                  # ContextResolver ABC + URL/domain extractor
│   │   ├── macos.py                 # pyobjc AXUIElement + NSWorkspace backend
│   │   ├── mock.py                  # Deterministic mock resolver for tests & CI
│   │   └── stubs.py                 # Extensible Windows UIA & Linux AT-SPI stubs
│   ├── policy.py                    # Sub-ms deterministic YAML policy engine
│   ├── gate.py                      # macOS osascript & Tkinter Human-in-the-Loop dialogs
│   ├── audit.py                     # Thread-safe JSONL audit logger with password redaction
│   ├── proxy.py                     # MCP stdio proxy server & interception pipeline
│   └── cli.py                       # `pixelguard` CLI entry point
└── tests/
    ├── test_policy.py
    ├── test_context.py
    ├── test_interceptor.py
    └── test_cli.py
```

---

## Setup

### 1. Install (Python 3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On macOS (`darwin`), `pyobjc-framework-ApplicationServices` and `pyobjc-framework-Cocoa` are installed automatically.

### 2. Grant macOS Accessibility Permission

Open **System Settings → Privacy & Security → Accessibility** and enable your terminal app (e.g., Terminal, iTerm2, Warp, or Cursor) so `AXUIElementCopyElementAtPosition` can inspect UI elements under `(x, y)`.

### 3. Verify Context & Policy

```bash
# Validate policy.yaml syntax and compiled regexes
pixelguard validate-policy --policy policy.yaml

# Probe the live UI element at screen coordinates (500, 300)
pixelguard test-context --x 500 --y 300 --policy policy.yaml

# Run unit tests
pytest
```

---

## Drop-In MCP Configuration

Wrap any existing computer-use MCP server by pointing your agent's MCP config at `pixelguard run`:

```json
{
  "mcpServers": {
    "computer-use": {
      "command": "pixelguard",
      "args": ["run", "--policy", "/path/to/policy.yaml", "--downstream", "npx -y @opensky/computer-use-mcp"]
    }
  }
}
```

*(3 lines inside `computer-use`: swap your existing `command`/`args` into `--downstream`.)*

---

## Policy Schema (`policy.yaml`)

Rules are evaluated **top-to-bottom**; the first matching rule wins. If no rule matches, `default_action` applies.

```yaml
version: 1
default_action: ALLOW          # ALLOW | DENY | REQUIRE_APPROVAL
approval_timeout_seconds: 15   # Auto-deny timeout for REQUIRE_APPROVAL

rules:
  - name: approve_payment_domains_submit
    description: Require human approval before clicking pay/confirm on billing domains.
    verdict: REQUIRE_APPROVAL
    actions: [click, double_click]
    match:
      app: "Google*"                              # Exact or glob (string or list)
      domain: [stripe.com, paypal.com]            # Exact, subdomain, or glob
      element_role: [AXButton, AXLink]            # Accessibility role
      element_label_regex: "(?i)\\b(pay|confirm)\\b"
      text_regex: null                            # Regex on typed text or shell command
```

Every intercepted action, resolved UI context, rule match, approval decision, and latency metric is logged to `~/.pixelguard/audit.jsonl` (values typed into `AXSecureTextField` elements are automatically redacted).

---

## License

MIT — see [LICENSE](LICENSE).