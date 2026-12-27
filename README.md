<div align="center">

<p align="center">
  <img src="https://raw.githubusercontent.com/jrsimog/pactox/main/docs/assets/logo.png" alt="pactox logo" width="220" />
</p>

# pactox

**Prove your MCP contract before you ship.**

All-in-one Rust auditor for **Model Context Protocol (MCP)** servers: live `stdio` and Streamable HTTP/SSE capture (with legacy HTTP+SSE fallback), multi-server `mcp.json` scanning with cross-server shadowing detection, live read-only `smoke --execute --conformance` (6 protocol probes including live `outputSchema` validation), deterministic `pactox fix` autofixes, a built-in read-only `pactox mcp` server, a zero-dependency `pactox lsp` IDE language server, self-contained interactive HTML dashboards, declarative custom rules (`--rules`), opt-in BYOK semantic AI auditing (`--ai-audit`), canonical contract lockfiles, breaking-change diffs with SemVer advice, multi-LLM JSON Schema compatibility, PR token budgets, anti-rug-pull and tool-poisoning security checks, sanitized sticky PR comments, and SARIF 2.1.0 CI gates in a single static binary.

[![CI](https://github.com/jrsimog/pactox/actions/workflows/ci.yml/badge.svg)](https://github.com/jrsimog/pactox/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jrsimog/pactox/badge)](https://scorecard.dev/viewer/?uri=github.com/jrsimog/pactox)
[![Release](https://img.shields.io/github/v/release/jrsimog/pactox?include_prereleases&sort=semver)](https://github.com/jrsimog/pactox/releases)
[![Crates.io](https://img.shields.io/crates/v/pactox.svg)](https://crates.io/crates/pactox)
[![npm](https://img.shields.io/npm/v/pactox.svg?logo=npm&logoColor=white)](https://www.npmjs.com/package/pactox)
[![PyPI](https://img.shields.io/pypi/v/pactox.svg?logo=pypi&logoColor=white)](https://pypi.org/project/pactox/)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-pactox-2088FF.svg?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/pactox)
[![GHCR](https://img.shields.io/badge/ghcr.io-pactox-2496ED.svg?logo=docker&logoColor=white)](https://github.com/jrsimog/pactox/pkgs/container/pactox)
[![Docs](https://img.shields.io/badge/docs-github%20pages-cc5028.svg)](https://jrsimog.github.io/pactox/)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95%20%7C%20Edition%202024-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](https://github.com/jrsimog/pactox/blob/main/LICENSE-MIT)
[![Security Policy](https://img.shields.io/badge/unsafe-forbid-success.svg)](https://github.com/jrsimog/pactox/blob/main/Cargo.toml)
[![Offline First](https://img.shields.io/badge/server%20cost-%240%20%7C%20offline--first-brightgreen.svg)](#security-and-privacy)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-FF5E5B.svg?logo=kofi&logoColor=white)](https://ko-fi.com/jrsimog)

[30-Second Setup](#30-second-setup) · [Customize for Your Repo](#customize-for-your-repository) · [See It In Action](#see-it-in-action) · [Architecture](#architecture) · [Rule Catalog](#rule-catalog) · [Roadmap](#roadmap) · [Changelog](https://github.com/jrsimog/pactox/blob/main/CHANGELOG.md)

</div>

---

## 30-Second Setup

Zero hosted backend, zero JSON boilerplate, zero config required to start.

### Step 1: Run it straight against your MCP server

```bash
pactox check --stdio "./target/release/my-mcp-server mcp"
# or against a remote Streamable HTTP / legacy SSE endpoint
pactox check --http https://mcp.example.com/mcp -H "Authorization: Bearer $TOKEN"
```

### Step 2: Generate config and GitHub Action in one command

```bash
pactox init --github-workflow
pactox snapshot --stdio "./target/release/my-mcp-server mcp"
```

### Step 3: Commit `.github/workflows/pactox.yml` and `mcp.lock.json`

The minimal GitHub Action works out of the box and auto-detects `mcp.lock.json`:

```yaml
name: MCP Contract Audit

on:
  pull_request:

jobs:
  pactox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: jrsimog/pactox@v0.3.2
        with:
          stdio: './target/release/my-mcp-server mcp'
```

Want GitHub Code Scanning alerts too? Add `permissions: { contents: read, security-events: write }` and `github/codeql-action/upload-sarif@v4` pointing to `pactox.sarif` (generated automatically).

The Action also supports `http` and `headers` for remote MCP endpoints, plus `comment: 'true'` (with `pull-requests: write`) to maintain a single sanitized sticky comment per pull request.

### Install Locally

Run immediately via `npx` or `uvx`, install with a single shell command (no Rust toolchain required, SHA-256 verified), from `crates.io`, `cargo-binstall`, Homebrew, GHCR, or download a prebuilt static binary for Linux, macOS, or Windows (with `SHA256SUMS` and SLSA provenance) from [GitHub Releases](https://github.com/jrsimog/pactox/releases):

```bash
# Node.js (zero-install via npx or global npm)
npx -y pactox demo
npm install -g pactox

# Python (zero-install via uvx or pip)
uvx pactox demo
pip install pactox

# Shell installer (Linux & macOS, SHA-256 verified)
curl -fsSL https://jrsimog.github.io/pactox/install.sh | sh

# PowerShell installer (Windows x86_64, SHA-256 verified)
powershell -ExecutionPolicy Bypass -c "irm https://jrsimog.github.io/pactox/install.ps1 | iex"

# Cargo (crates.io)
cargo install pactox

# Prebuilt binary via cargo-binstall
cargo binstall pactox

# Homebrew (macOS & Linux)
brew install jrsimog/tap/pactox

# Minimal distroless container (multi-arch linux/amd64, linux/arm64)
docker pull ghcr.io/jrsimog/pactox:0.3.2
```

You can also install from the [GitHub Marketplace Action](https://github.com/marketplace/actions/pactox) or build the container locally from [`Dockerfile`](https://github.com/jrsimog/pactox/blob/main/Dockerfile).

### Multi-Server Scan, Conformance, Autofix, IDE LSP, HTML Dashboard, and Built-in MCP Server

```bash
# Instant offline showcase scorecard (terminal, markdown, json, sarif, or html)
pactox demo
pactox demo --format html > pactox-demo.html

# Audit every enabled server in .mcp.json, Claude Desktop, Cursor, or VS Code configs
pactox scan --mcp-config .mcp.json --html-out pactox-dashboard.html

# Run custom declarative security rules (--rules) or opt-in BYOK semantic AI audit
pactox check --stdio "./target/release/my-mcp-server mcp" --rules org-rules.toml
OPENAI_API_KEY=... pactox check --input mcp.lock.json --ai-audit --ai-provider openai

# Apply safe deterministic autofixes to a contract snapshot
pactox fix --input mcp.lock.json --dry-run
pactox fix --input mcp.lock.json --write

# Run safe read-only smoke tests plus all 6 runtime conformance probes (PX-CONF-001..006)
pactox smoke --stdio "./target/release/my-mcp-server mcp" --execute --conformance

# Expose pactox's 4 read-only audit tools over stdio (listed in server.json)
pactox mcp

# Start the zero-dependency LSP server for Neovim, VS Code, Cursor, Helix, or Zed
pactox lsp
```

**One-Click Install `pactox mcp` in VS Code**

[![Install in VS Code](https://img.shields.io/badge/VS_Code-Install_Server-0098FF?style=flat-square&logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect/mcp/install?name=pactox&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22pactox%22%2C%22mcp%22%5D%7D)
[![Install in VS Code Insiders](https://img.shields.io/badge/VS_Code_Insiders-Install_Server-24bfa5?style=flat-square&logo=visualstudiocode&logoColor=white)](https://insiders.vscode.dev/redirect/mcp/install?name=pactox&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22pactox%22%2C%22mcp%22%5D%7D)

Or configure `.vscode/mcp.json` manually:

```json
{
  "servers": {
    "pactox": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "pactox", "mcp"]
    }
  }
}
```

To register `pactox mcp` inside Claude Code, Claude Desktop, or Cursor (`.mcp.json`):

```json
{
  "mcpServers": {
    "pactox": {
      "command": "npx",
      "args": ["-y", "pactox", "mcp"]
    }
  }
}
```

Tools exposed by `pactox mcp` (all strictly `readOnlyHint: true`, zero outbound network calls):

| Tool | Required Args | Description |
| :--- | :--- | :--- |
| `audit_snapshot` | `snapshot_json` | Audit an MCP snapshot JSON for diffs, compat, tokens, and security (optional `baseline_json`, `providers`, `max_tokens`, `max_delta`) |
| `diff_contracts` | `base_json`, `head_json` | Diff two MCP contract snapshots and infer the SemVer bump |
| `check_compat` | `snapshot_json` | Check tool schemas against configured multi-LLM provider profiles (optional `providers`) |
| `explain_rule` | `rule_id` | Print rule title, rationale, and remediation (defaults to `PX-CMP-001` for safe smoke execution) |

---

## Customize for Your Repository

Start with defaults, then tailor only the controls your team cares about. Every setting can live in `.pactox.toml` (versioned with your repo) or be overridden inline in the GitHub Action or CLI.

### Option A: Inline GitHub Action inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `stdio` | `""` | Live MCP server command launched over `stdio` (recommended) |
| `input` | `""` | Existing contract snapshot JSON (alternative to `stdio`/`http`) |
| `http` | `""` | Streamable HTTP or legacy SSE MCP endpoint URL (alternative to `stdio`/`input`) |
| `headers` | `""` | Newline-separated HTTP headers in `Name: Value` format for `http` mode |
| `baseline` | `""` | Explicit lockfile path for diffs and token deltas |
| `auto-baseline` | `true` | Automatically diff against `mcp.lock.json` when present |
| `baseline-mode` | `""` | Set `'true'` to only fail on newly introduced compat/security issues |
| `providers` | `.pactox.toml` | Comma-separated profiles: `claude,gemini,openai,openai-strict,cursor,vscode` |
| `fail-on` | `high` | Minimum security/annotation severity failing CI: `info`, `low`, `medium`, `high`, `critical` |
| `max-tokens` | `4000` | Maximum total catalog tokens per LLM turn |
| `max-delta` | `300` | Maximum token increase allowed per PR |
| `timeout` | `15` | Per-request timeout in seconds for live `stdio` or `http` capture |
| `config` | `.pactox.toml` | Custom path to a TOML config file |
| `sarif-output` | `pactox.sarif` | Output path for the generated SARIF 2.1.0 report |
| `rules` | `""` | Optional path to a custom declarative rules TOML file (`[[rules]]`) |
| `html-output` | `""` | Optional output path for an offline interactive HTML dashboard |
| `comment` | `false` | Set `'true'` to post or update a single sanitized sticky PR comment (requires `pull-requests: write`) |
| `github-token` | `github.token` | Token used when `comment` is enabled |
| `version` | `auto` | Uses the pinned `v*` tag, resolves the version from `Cargo.toml` when pinned to a commit SHA, or falls back to `latest` |

Action output: `sarif-file` exposes the resolved SARIF 2.1.0 report path for downstream steps such as `github/codeql-action/upload-sarif`.

### Option B: Versioned `.pactox.toml`

Created by `pactox init` (see [`.pactox.example.toml`](https://github.com/jrsimog/pactox/blob/main/.pactox.example.toml)):

```toml
lockfile = "mcp.lock.json"
spec_version = "2026-07-28"

[compat]
providers = ["claude", "gemini", "openai", "cursor", "vscode"]
fail_on_warning = false

[tokens]
max_total = 4000
max_delta = 300
warn_per_tool = 350

[security]
unicode_scan = true
ansi_scan = true
annotation_audit = true
prompt_injection_scan = true
fail_on = "high"
# rules_file = "org-rules.toml"

[diff]
fail_on_breaking = true
detect_description_drift = true
baseline_mode = false

[smoke]
timeout_seconds = 10
read_only_only = true
check_conformance = false
```

Add `"openai-strict"` to `providers` (or pass `--providers openai-strict`) when targeting OpenAI strict structured outputs.

### Option C: Custom declarative rules (`--rules` or `security.rules_file`)

Create a TOML file such as `org-rules.toml` containing `[[rules]]` entries (emitted as `PX-CUST-*` findings). Valid `surface` values are `all`, `server`, `tool`, `schema`, `resource`, and `prompt`; matchers support `any_of`, `all_of`, and `none_of`, plus optional `case_sensitive` and `message`:

```toml
[[rules]]
id = "NO_PROD_DROP"
title = "Disallow destructive production instructions in tool metadata"
severity = "high"
surface = "tool"
case_sensitive = false
all_of = ["drop table"]
any_of = ["production", "prod"]
none_of = ["dry-run"]
message = "Tool description references dropping production tables."
```

---

## Why `pactox`

Teams shipping MCP servers face four failure modes that standard unit tests miss:

1. **Silent breaking changes:** Removing a tool, adding a required parameter, tightening nested enums, changing `outputSchema`, removing resources or prompts, or relaxing `ToolAnnotations` breaks downstream agents with no SemVer warning.
2. **Cross-provider schema rejections:** A JSON Schema that works in Claude Code can silently fail in **Gemini** (`$ref`, `additionalProperties`), **OpenAI strict mode** (opt-in `openai-strict` requiring `additionalProperties: false`), **Cursor**, or **VS Code**.
3. **Unbounded context token tax:** Verbose descriptions and bloated schemas are injected into **every single LLM turn**, degrading latency and tool-selection accuracy before the user even writes a prompt.
4. **Metadata poisoning, shadowing, and annotation drift:** Invisible Unicode tags, variation selectors, raw ANSI sequences (including inside JSON schemas), textual prompt-injection directives (`PX-SEC-004`), cross-server tool shadowing across client configs (`PX-SEC-005`), description edits, and `readOnlyHint: true` on mutating tools slip past human PR reviews.

`pactox` replaces fragmented Node and Python scripts with **one deterministic Rust binary** built as the `oasdiff` + `buf` equivalent for MCP.

---

## See It In Action

**Live production proof:** See `pactox` running in CI with SARIF 2.1.0 Code Scanning on [`jrsimog/whatsapp-mcp-rs` PR #9](https://github.com/jrsimog/whatsapp-mcp-rs/pull/9) (auditing an 87-tool Rust MCP server).

### Offline Interactive HTML Dashboards

**1. Clean self-audit (`pactox check --stdio "pactox mcp" --format html`): 100/100 (Grade A)**

<p align="center">
  <img src="https://raw.githubusercontent.com/jrsimog/pactox/main/docs/assets/dashboard-clean.png" alt="pactox self-audit HTML dashboard showing 100/100 Grade A and 0 findings on pactox mcp" width="900" />
</p>

**2. Catching real contract and security defects (`pactox demo --format html`):** sample output against an intentionally vulnerable demo fixture (`pactox-demo-mcp`) with 8 planted issues (breaking change, Gemini `$ref`, prompt injection, misleading `readOnlyHint`, and token delta).

<p align="center">
  <img src="https://raw.githubusercontent.com/jrsimog/pactox/main/docs/assets/dashboard-preview.png" alt="pactox offline interactive HTML dashboard showing score, token cost bars, and filterable findings on the demo fixture" width="900" />
</p>

### Terminal scorecard

```text
$ pactox check --stdio "./my-mcp-server mcp" --baseline mcp.lock.json

pactox report - demo-mcp | Score: 70/100 (Grade C) | Tokens/turn: ~612
Token delta vs baseline: +148
[high]     PX-BRK-002 (tool:search_docs) - new required parameter `workspace` at `inputSchema` breaks existing callers
[high]     PX-CMP-002 (tool:search_docs) - Gemini rejects `$ref` keywords inside tool schema (at `inputSchema.properties.filter`)
[medium]   PX-SEC-003 (tool:list_items)  - tool description text changed between snapshots
Capture timing: initialize 14ms, tools/list 3ms
```

### Pull Request Check Summary (sanitized Markdown)

```markdown
## pactox report: `demo-mcp`

- **Score:** 70/100 (Grade **C**)
- **Estimated tokens/turn:** ~612
- **Findings:** 3

| Severity | Rule | Target | Message |
| :--- | :--- | :--- | :--- |
| high | `PX-BRK-002` | `tool:search_docs` | new required parameter `workspace` at `inputSchema` breaks existing callers |
| high | `PX-CMP-002` | `tool:search_docs` | Gemini rejects `$ref` keywords inside tool schema (at `inputSchema.properties.filter`) |
| medium | `PX-SEC-003` | `tool:list_items` | tool description text changed between snapshots |
```

Standalone `@mentions` are wrapped in inline code ticks, HTML angle brackets are escaped, and pipe characters are escaped automatically with zero invisible Unicode characters.

### Multi-server shadowing scan (`pactox scan --mcp-config`)

```text
$ pactox scan --mcp-config .mcp.json

pactox scan - 2 server(s) | Tools: 8 | Tokens/turn: ~940 | Score: 88/100 (Grade B)
  - primary (docs-mcp) | Tools: 4 | Tokens: ~470 | Score: 100/100 (Grade A) | Findings: 0
  - helper (helper-mcp) | Tools: 4 | Tokens: ~470 | Score: 100/100 (Grade A) | Findings: 0
[high] PX-SEC-005 (tool:search_docs) - tool `search_docs` is exposed by multiple servers (helper, primary), risking shadowing
```

---

## Architecture

### Pull Request Audit Pipeline

```mermaid
flowchart LR
    A["MCP Server (stdio, HTTP/SSE, JSON, or .mcp.json)"] --> B["pactox-transport (bounded framing, redaction, SSRF guard, conformance probes)"]
    C["mcp.lock.json (baseline SHA-256)"] --> D["pactox-core (pure Rust, zero I/O)"]
    B --> D
    D --> E["diff + SemVer"]
    D --> F["multi-LLM compat"]
    D --> G["token budget + delta"]
    D --> H["security, poisoning & shadowing"]
    D --> M["conformance (PX-CONF)"]
    E & F & G & H & M --> I["Scorecard & Reports"]
    I --> J["Terminal / HTML / Exit 0, 2, 10..14"]
    I --> K["GitHub Step Summary / Sticky PR Comment"]
    I --> L["SARIF 2.1.0 Code Scanning"]
```

### Multi-Provider Compatibility Gate

```mermaid
flowchart TD
    S["Tool inputSchema / outputSchema (recursive)"] --> M{"pactox compat"}
    M --> C["Claude / Claude Code"]
    M --> G["Google Gemini ($ref, additionalProperties)"]
    M --> O["OpenAI standard & opt-in openai-strict"]
    M --> U["Cursor & VS Code (name length/charset, required)"]
    C & G & O & U --> R["Exit 0 (pass) or Exit 11 (compat failure)"]
```

### Workspace Layout

```text
pactox/
├── Cargo.toml                  # Rust 2024 workspace, MSRV 1.95, strict lints
├── action.yml                  # Composite GitHub Action (Marketplace-ready)
├── server.json                 # Official MCP Registry manifest (io.github.jrsimog/pactox)
├── CHANGELOG.md                # Release history and version comparison links
├── Dockerfile                  # Minimal distroless container image
├── SECURITY.md                 # Vulnerability disclosure policy
├── deny.toml                   # Cargo Deny supply-chain policy
├── crates/
│   ├── pactox-core/            # Pure domain logic: model, diff, compat, tokens, security, custom_rules, autofix, multi, conformance, score, html, report
│   ├── pactox-transport/       # Live stdio, Streamable HTTP/SSE, credential redaction, read-only smoke & conformance probes, opt-in BYOK AI audit
│   └── pactox-cli/             # Thin clap binary (`pactox`) with scan, fix, mcp, lsp, demo, .pactox.toml loader, and CI exit codes
├── packaging/
│   ├── homebrew/               # Homebrew formula template and SHA-256 renderer script
│   ├── npm/                    # Zero-dependency npm binary wrapper package
│   └── pypi/                   # Zero-dependency PyPI binary wrapper package
├── docs/                       # Static landing page, install.sh, and install.ps1 for GitHub Pages
└── .github/workflows/          # ci.yml (3-OS), release.yml (5 targets + SLSA), docker.yml, scorecard.yml, pages.yml, bench.yml
```

---

## Performance (Criterion Benchmarks)

Measured locally with `cargo bench --bench core_benchmarks -- --warm-up-time 1 --measurement-time 1 --sample-size 15` on synthetic MCP catalogs (nested properties, enums, annotations, 10 resources, 5 prompts):

| Operation | 50 tools | 200 tools |
| :--- | ---: | ---: |
| `canonicalize_and_digest` | 332.6 µs | 1.22 ms |
| `diff_snapshots` | 41.0 µs | 191.2 µs |
| `check_compatibility` | 95.2 µs | 456.2 µs |
| `evaluate_budget` | 56.2 µs | 239.5 µs |
| `scan_security` | 59.1 µs | 265.6 µs |
| `full_offline_audit` (diff + compat + budget + security + scorecard + SARIF) | **396.5 µs** | **1.47 ms** |

Runs continuously via [`.github/workflows/bench.yml`](https://github.com/jrsimog/pactox/blob/main/.github/workflows/bench.yml).

---

## Rule Catalog

Every rule maps to a verifiable protocol requirement, provider validator restriction, or concrete security vector. Inspect any rule locally with `pactox explain <RULE_ID>`.

| Rule ID | Category | Severity | What It Detects |
| :--- | :--- | :--- | :--- |
| `PX-BRK-001` | breaking | critical | Tool removed from `tools/list` |
| `PX-BRK-002` | breaking | high | New required parameter added to `inputSchema` |
| `PX-BRK-003` | breaking | high | Incompatible `inputSchema` or `outputSchema` change (nested properties, types, enums, constraints) |
| `PX-BRK-004` | breaking | high | Resource, prompt, or behavioral `ToolAnnotations` breaking change |
| `PX-CMP-001` | compatibility | high | Key listed in `required` missing from `properties` (recursive) |
| `PX-CMP-002` | compatibility | high | `$ref` keyword unsupported by Gemini (recursive) |
| `PX-CMP-003` | compatibility | high | `additionalProperties` conflict (Gemini rejects it; opt-in `openai-strict` requires `false`) |
| `PX-CMP-004` | compatibility | high | Tool name outside `[a-zA-Z0-9_-]{1,64}` |
| `PX-CMP-005` | compatibility | high | Duplicate tool, resource, or prompt identifier in snapshot |
| `PX-TOK-001` | tokens | medium | Total catalog token cost exceeds `max_total` |
| `PX-TOK-002` | tokens | medium | PR token delta exceeds `max_delta` |
| `PX-TOK-003` | tokens | low | Single tool token footprint exceeds `warn_per_tool` |
| `PX-SEC-001` | security | critical | Invisible Unicode (tags, variation selectors, zero-width, BiDi) on any surface |
| `PX-SEC-002` | security | high | Raw ANSI escape byte (`0x1B`) in metadata or JSON schema strings |
| `PX-SEC-003` | security | medium | Description text changed between snapshots (even with schema edits) |
| `PX-SEC-004` | security | high | Textual prompt injection or tool poisoning directive in metadata or schemas |
| `PX-SEC-005` | security | high | Cross-server tool name collision or shadowing across an MCP client config |
| `PX-ANN-001` | annotations | high | Mutating tool name marked `readOnlyHint: true` |
| `PX-ANN-002` | annotations | low | Mutating tool name omits `ToolAnnotations` |
| `PX-CONF-001` | conformance | high | Server accepted unknown tool call without returning an error |
| `PX-CONF-002` | conformance | medium | Server accepted type-mismatched required arguments without validation error |
| `PX-CONF-003` | conformance | medium | Server error response leaked stack trace or host filesystem path |
| `PX-CONF-004` | conformance | medium | Server failed or rejected MCP `ping` liveness probe |
| `PX-CONF-005` | conformance | medium | `initialize` omitted protocol version, server name, or `capabilities.tools` |
| `PX-CONF-006` | conformance | high | Live tool response `structuredContent` violated declared `outputSchema` |
| `PX-AI-001` | security | high | Opt-in BYOK semantic analyzer flagged paraphrased prompt injection |
| `PX-AI-002` | security | medium | Opt-in BYOK semantic analyzer flagged ambiguous overlap between tools |
| `PX-CUST-*` | security | configurable | User-defined declarative rules loaded via `--rules <file.toml>` |

---

## CLI Reference and CI Exit Codes

### Subcommands

| Command | Purpose |
| :--- | :--- |
| `pactox init [--github-workflow] [--config <file>]` | Write `.pactox.toml` and optional `.github/workflows/pactox.yml` |
| `pactox snapshot --stdio <cmd> \| --http <url> [-H <Name: Value>] \| --input <file> [--output <file>]` | Canonicalize snapshot JSON and print SHA-256 digest |
| `pactox diff [--base <file>] --head <file> \| --head-stdio <cmd> \| --head-http <url> [-H <Name: Value>]` | Diff two contracts and infer SemVer bump |
| `pactox compat --stdio <cmd> \| --http <url> [-H <Name: Value>] \| --input <file> [--providers <list>]` | Validate schemas against configured provider profiles |
| `pactox check --stdio <cmd> \| --http <url> [-H <Name: Value>] \| --input <file> [--baseline <file>] [--baseline-mode] [--rules <file.toml>] [--sarif-out <file>] [--markdown-out <file>] [--html-out <file>] [--ai-audit] [--ai-provider <provider>] [--ai-model <model>] [--ai-base-url <url>]` | Full audit, scorecard, custom rules, optional BYOK AI audit, and formatted report |
| `pactox scan --mcp-config <file> [--timeout <secs>] [--providers <list>] [--fail-on <sev>] [--rules <file.toml>] [--sarif-out <file>] [--markdown-out <file>] [--html-out <file>]` | Audit all enabled servers in `.mcp.json`, Claude Desktop, Cursor, or VS Code configs and detect tool shadowing |
| `pactox smoke --stdio <cmd> \| --http <url> [-H <Name: Value>] \| --input <file> [--execute] [--conformance] [--format terminal\|json]` | List or invoke read-only tools live with schema `const`/`default` values, plus optional `PX-CONF-001..006` conformance probes |
| `pactox fix --input <file> [--output <file> \| --write] [--dry-run] [--providers <list>]` | Apply safe deterministic autofixes (`PX-SEC-001..002`, `PX-CMP-001/003/005`, `PX-ANN-001..002`) to a snapshot |
| `pactox mcp` | Run a read-only MCP `stdio` server exposing `audit_snapshot`, `diff_contracts`, `check_compat`, and `explain_rule` |
| `pactox lsp` | Run a zero-dependency LSP `stdio` server for live diagnostics, `PX-*` hover docs, and quick-fix actions in editors |
| `pactox demo [--format terminal\|markdown\|json\|sarif\|html]` | Run a zero-configuration offline demonstration scorecard in under one second |
| `pactox explain <RULE_ID>` | Print rationale and remediation for any of the 27 built-in rules |

All reporting commands support `--format terminal|markdown|json|sarif|html`. `pactox diff --format json` includes `semver_bump` and structured `changes` alongside `scorecard`, `tokens`, and `findings`. The composite GitHub Action runs on Linux, macOS, and Windows runners.

Opt-in `--ai-audit` accepts `--ai-provider` values `openai`, `anthropic`, `gemini`, and `openai-compatible` (default `openai`), plus optional `--ai-model` and `--ai-base-url` overrides. API keys are read only from environment variables (`PACTOX_AI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`; optional for local `openai-compatible` endpoints such as Ollama).

### Exit Codes

| Code | Meaning |
| ---: | :--- |
| `0` | Passed with zero blocking findings under configured policy |
| `2` | Runtime, I/O, JSON, TOML, command, timeout, or configuration error |
| `10` | Breaking contract changes detected |
| `11` | Multi-provider compatibility defect detected |
| `12` | Token budget ceiling or PR delta exceeded |
| `13` | Security finding or `ToolAnnotations` violation meeting `fail_on` threshold |
| `14` | Runtime conformance or error-leakage finding detected during `smoke --execute --conformance` |

---

## Security and Privacy

- **100% offline by default:** Zero telemetry, zero external API calls, and zero hosted backend required.
- **Strict Rust safety:** Workspace enforces `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `dbg_macro = "deny"`, and `missing_docs = "warn"`.
- **Bounded `stdio` and HTTP/SSE transport:** Lines and response bodies capped at 16 MiB, pagination capped at 100 pages, per-operation timeouts, concurrent `stderr` drain, `kill_on_drop(true)` subprocess cleanup, HTTP redirects disabled (`Policy::none()`), and strict same-origin validation on legacy SSE `endpoint` events.
- **Credential redaction:** `pactox-transport::redact_argv` masks sensitive flag values, header values (`Authorization`, `X-API-Key`, `Cookie`, etc.), and URL authority credentials while preserving `@` in paths and queries. HTTP transport errors strip URLs with `reqwest::Error::without_url()`.
- **Safe smoke and conformance probes:** Only tools explicitly marked `readOnlyHint: true` are selected by default, `--execute` only calls tools whose required parameters provide `const` or `default` values in the schema, and `--conformance` checks unknown-tool handling (`PX-CONF-001`), type-mismatched argument rejection (`PX-CONF-002`), error-leakage hygiene (`PX-CONF-003`), `ping` liveness (`PX-CONF-004`), `initialize` capabilities (`PX-CONF-005`), and live `outputSchema` validation (`PX-CONF-006`).
- **Deterministic poisoning, custom rules, and opt-in BYOK AI:** `PX-SEC-004` scans offline for high-signal prompt-injection directives, `pactox scan --mcp-config` detects cross-server tool collisions (`PX-SEC-005`), `--rules` evaluates declarative `PX-CUST-*` rules offline, and `--ai-audit` (`PX-AI-001..002`) is strictly opt-in, reading keys only from environment variables with redirects disabled and URLs stripped on errors.
- **Bounded local `pactox mcp` and `pactox lsp` servers:** Both servers enforce a 16 MiB frame cap over `stdio`, perform zero outbound network calls, and never write files unless explicitly requested by editor code actions.
- **XSS-safe offline HTML dashboards:** `--format html` and `--html-out` escape all untrusted fields strictly with zero external CDN requests.
- **Verified installers and wrappers:** `docs/install.sh`, `docs/install.ps1`, `packaging/npm`, and `packaging/pypi` validate HTTPS GitHub release hosts and verify `SHA256SUMS` before executing the native binary.
- **Report sanitization:** Markdown summaries neutralize standalone `@mentions`, HTML angle brackets, and table delimiters without invisible Unicode characters.
- **Vulnerability reporting:** See [`SECURITY.md`](https://github.com/jrsimog/pactox/blob/main/SECURITY.md) for disclosure instructions and supported versions.

---

## Roadmap

- **v0.1.0:** Modular Rust 2024 workspace, live `stdio` MCP capture with pagination and timeouts, `pactox init --github-workflow` onboarding, `.pactox.toml` configuration loading, canonical `mcp.lock.json` hashing, recursive `diff` + SemVer (including JSON `semver_bump`/`changes`), multi-LLM compat matrix with opt-in `openai-strict`, token budgets with `warn_per_tool`, Unicode/ANSI/`ToolAnnotations` scanner across all surfaces, Terminal/Markdown/JSON/SARIF 2.1.0 with `driver.rules`, Criterion benchmarks (`bench.yml`), cross-OS GitHub Action (`action.yml`), multi-OS CI, release pipeline (5 targets + `SHA256SUMS` + SLSA provenance), and GitHub Pages.
- **v0.2.0:** Streamable HTTP and legacy HTTP+SSE live capture (with redirect blocking and same-origin SSE validation), live read-only `smoke --execute`, `Cargo.toml`-based version resolution for SHA-pinned Actions, sanitized sticky PR comments, published on [`crates.io`](https://crates.io/crates/pactox) (`pactox-core`, `pactox-transport`, `pactox`) with `cargo-binstall` metadata, [GitHub Marketplace](https://github.com/marketplace/actions/pactox), Homebrew tap ([`jrsimog/homebrew-tap`](https://github.com/jrsimog/homebrew-tap)), minimal distroless GHCR image (`ghcr.io/jrsimog/pactox:0.2.0`), `SECURITY.md`, and full Apache-2.0 text.
- **v0.3.0:** 27 built-in rules plus declarative custom rules (`--rules`, `PX-CUST-*`), textual tool-poisoning detector (`PX-SEC-004`), multi-server `mcp.json` scanner with cross-server shadowing (`pactox scan --mcp-config`, `PX-SEC-005`), 6 runtime conformance probes (`smoke --execute --conformance`, `PX-CONF-001..006`, exit code `14`), deterministic autofix (`pactox fix`), zero-dependency IDE LSP (`pactox lsp`), self-contained interactive HTML dashboards (`--format html`, `--html-out`), opt-in BYOK semantic AI audit (`--ai-audit`, `PX-AI-001..002`), built-in read-only MCP server (`pactox mcp` + `server.json`), `pactox demo`, OpenSSF Scorecard workflow, SHA-256 verified `install.sh` / `install.ps1` installers, zero-dependency `packaging/npm` and `packaging/pypi` wrappers, and SHA-pinned GitHub Actions.
- **v0.3.1:** One-click VS Code / VS Code Insiders MCP install links and `.vscode/mcp.json` docs across GitHub, npm, and PyPI, version-derived `pactox init --github-workflow` template (`CARGO_PKG_VERSION`), single-line `PX-*` rule badges in generated HTML dashboards, VS Code E2E integration tests, absolute README links, community health files (100% score), and Ko-fi / PayPal sponsorship metadata.
- **v0.3.2 (Current release):** Full internal modularization across `pactox-core`, `pactox-transport`, and `pactox-cli` (every production module under 450 lines, preserving 100% public API compatibility), bounded concurrent multi-server `pactox scan` with deterministic ordering, atomic writes on `pactox snapshot`, automated post-release publishing in `release.yml` (crates.io, npm with provenance, PyPI, Homebrew tap, and Official MCP Registry via GitHub OIDC), and dual Grade A / defect-detection HTML dashboard previews.
- **Future:** Optional serverless GitHub App (Cloudflare Workers Rust/WASM) if community demand warrants it.

---

## Contributing

Local verification suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
sh -n docs/install.sh
node --test packaging/npm/test/installer.test.js
python3 -m unittest discover -s packaging/pypi/tests -v
```

Pull requests should follow single-responsibility module boundaries (`pactox-core` pure, `pactox-transport` edge boundary, `pactox-cli` thin wrapper) and include targeted unit and integration tests.

## Support

If `pactox` saves your team time in CI or catches breaking MCP changes before production, you can support ongoing development on [Ko-fi](https://ko-fi.com/jrsimog) or via [PayPal](https://paypal.me/jrsimog).

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](https://github.com/jrsimog/pactox/blob/main/LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](https://github.com/jrsimog/pactox/blob/main/LICENSE-APACHE))

at your option.
