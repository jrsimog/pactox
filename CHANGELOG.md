# Changelog

All notable changes to `pactox` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-12-27

### Added

- Automated post-release publishing jobs in `.github/workflows/release.yml` for `crates.io`, `npm` (with `--provenance`), `PyPI` (Trusted Publishing OIDC or API token), `jrsimog/homebrew-tap`, and the Official MCP Registry (`mcp-publisher` via GitHub OIDC with SHA-256 checksum verification).
- Clean `100/100 (Grade A)` self-audit HTML dashboard preview (`docs/assets/dashboard-clean.png`) alongside the `pactox demo` defect-catching preview in `README.md`.

### Changed

- Modularized internal implementation across `pactox-core` (`diff/`, `autofix/`, `security/`, shared `text_hygiene.rs`), `pactox-transport` (`http/`, `stdio/`, `smoke/`, `ai/`), and `pactox-cli` (`commands/`, `lsp/`, `mcp_server/`, `fs_atomic.rs`), keeping every production module under 450 lines while preserving 100% of public APIs and CLI behavior.
- Upgraded `pactox scan --mcp-config` to run multi-server captures with bounded concurrency (4 concurrent captures on a single `tokio` runtime via `Semaphore` and `JoinSet`) while preserving deterministic server ordering.
- Extended atomic file writes (`create_new`, `flush`, `sync_all`, `rename`) to `pactox snapshot` via `fs_atomic.rs`, switched `pactox smoke --format` to an exhaustive `SmokeFormat` enum, and added injectable environment lookup (`expand_env_placeholders_with`) in `mcp_config.rs`.

## [0.3.1] - 2026-12-27

### Added

- One-click VS Code and VS Code Insiders MCP installation links plus dedicated `.vscode/mcp.json` (`servers`) configuration across `README.md`, `docs/index.html`, `packaging/npm/README.md`, and `packaging/pypi/README.md`.
- Interactive HTML dashboard preview (`docs/assets/dashboard-preview.png`) and live production dogfooding proof link (`jrsimog/whatsapp-mcp-rs` PR #9) in `README.md`.
- Community health and sponsorship files (`CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, structured `.github/ISSUE_TEMPLATE/*`, `.github/FUNDING.yml`) reaching 100% GitHub Community Health.

### Changed

- `pactox init --github-workflow` now derives the pinned `jrsimog/pactox@v<version>` tag directly from `CARGO_PKG_VERSION` instead of a hardcoded version string.
- Converted all asset and repository links in `README.md` to absolute URLs for clean rendering on `crates.io`, `npmjs.com`, and external registries.
- Added `npm` and `PyPI` badges plus `npx` and `uvx` installation commands to `README.md` and `docs/index.html`, and refreshed the 1280x640 Social Preview card (`docs/assets/og-card.png`).

### Fixed

- Prevented `PX-*` rule IDs and severity badges from wrapping across lines inside generated offline HTML dashboards (`crates/pactox-core/src/html.rs`).

## [0.3.0] - 2026-12-22

### Added

- Deterministic offline textual prompt-injection and tool-poisoning detector (`PX-SEC-004`) across tool, resource, prompt, server, and schema strings, configurable via `security.prompt_injection_scan`.
- Multi-server MCP client configuration scanner (`pactox scan --mcp-config <file>`) supporting `.mcp.json`, Claude Desktop, Cursor (`mcpServers`), and VS Code (`servers`), with cross-server tool collision and shadowing detection (`PX-SEC-005`).
- Built-in read-only MCP `stdio` server (`pactox mcp`) exposing `audit_snapshot`, `diff_contracts`, `check_compat`, and `explain_rule` with 16 MiB bounded framing and zero outbound network calls.
- Official MCP Registry manifest (`server.json`) for `io.github.jrsimog/pactox` covering `npm`, `pypi`, and `oci` packages.
- Safe runtime conformance and error-leakage probes (`PX-CONF-001` through `PX-CONF-006`: unknown tool, invalid args, error leakage, `ping` liveness, `initialize` capabilities, and live `outputSchema` validation) via `pactox smoke --execute --conformance` and `smoke.check_conformance`, plus CI exit code `14`.
- Declarative custom security rule engine (`--rules <file.toml>` / `security.rules_file`) emitting `PX-CUST-*` findings across configurable surfaces with `any_of`, `all_of`, and `none_of` matchers.
- Deterministic snapshot autofix engine (`pactox fix --input <file> [--output <file> | --write] [--dry-run]`) repairing invisible Unicode, ANSI escapes, duplicate identifiers, dangling `required` keys, `additionalProperties` conflicts, and mutating `ToolAnnotations`.
- Zero-dependency Language Server Protocol server (`pactox lsp`) over bounded `stdio` providing live diagnostics on `mcp.lock.json`, `.mcp.json` (including plaintext secret warnings), and `.pactox.toml`, plus `PX-*` hover cards and quick-fix code actions.
- Self-contained, offline, XSS-safe interactive HTML dashboards (`--format html` and `--html-out <file>`) across `check`, `scan`, and `demo`.
- Opt-in BYOK semantic AI audit (`--ai-audit`, `PX-AI-001`, `PX-AI-002`) supporting OpenAI, Anthropic, Google Gemini, and OpenAI-compatible local endpoints (such as Ollama), with credentials read solely from environment variables and redacted in debug/error output.
- Zero-configuration offline showcase command (`pactox demo`) supporting `terminal`, `markdown`, `json`, `sarif`, and `html`.
- Official shell installers (`docs/install.sh` and `docs/install.ps1`) with strict `SHA256SUMS` verification served via GitHub Pages.
- Zero-dependency binary wrapper packages under `packaging/npm` and `packaging/pypi` with HTTPS GitHub host allowlisting and constant-time SHA-256 verification.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`) and badge in `README.md`.
- Self-dogfooding integration tests verifying `pactox check` (`100/100`, Grade A) and `pactox smoke --execute --conformance` against `pactox mcp`.

### Changed

- Expanded `RULE_CATALOG` from 17 rules across 5 families to 27 built-in rules across 6 families (`breaking`, `compatibility`, `tokens`, `security`, `annotations`, `conformance`) plus unlimited user-defined `PX-CUST-*` custom rules.
- Upgraded GitHub Actions workflows to SHA-pinned `actions/checkout@v7.0.1` and `docker/*` major versions (`setup-qemu-action@v4`, `setup-buildx-action@v4`, `login-action@v4`, `build-push-action@v7`).
- Updated `README.md`, `docs/index.html`, `docs/app.js`, `docs/styles.css`, `SECURITY.md`, `AGENTS.md`, crate docs, and review guides to match `v0.3.0`.

### Security

- Added top-level `permissions: { contents: read }` to `.github/workflows/ci.yml` and pinned Scorecard steps by full 40-character commit SHAs.
- Enforced strict member validation (rejecting absolute paths and `..` traversal) when extracting release archives in `packaging/pypi`.

## [0.2.0] - 2026-12-21

### Added

- Streamable HTTP and legacy HTTP+SSE live MCP capture (`--http`, `--head-http`, `-H/--header`) across `snapshot`, `diff`, `compat`, `check`, `smoke`, and `action.yml`.
- Live read-only smoke execution (`pactox smoke --execute`) invoking only `readOnlyHint: true` tools whose required parameters provide schema `const` or `default` values.
- `Cargo.toml`-based version auto-resolution when pinning `jrsimog/pactox` to a full 40-character commit SHA.
- Opt-in sanitized sticky PR comment support (`comment: 'true'`) in `action.yml` with graceful HTTP 403 warning fallback.
- Packaging and publication across `crates.io` (`pactox-core`, `pactox-transport`, `pactox`) with `cargo-binstall` metadata, GitHub Marketplace, Homebrew tap (`jrsimog/homebrew-tap`), and multi-arch distroless GHCR container (`ghcr.io/jrsimog/pactox:0.2.0`).
- `SECURITY.md` disclosure policy and full Apache-2.0 license text.

### Security

- Disabled HTTP redirects (`Policy::none()`), enforced same-origin validation on legacy SSE `endpoint` events, and stripped URLs from `reqwest` transport errors via `without_url()`.

## [0.1.0] - 2026-12-20

### Added

- Modular Rust 2024 workspace (`pactox-core`, `pactox-transport`, `pactox-cli`) with MSRV `1.95` and strict workspace lints (`unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `missing_docs = "warn"`).
- Bounded live `stdio` MCP capture with pagination, concurrent `stderr` draining, timeouts, `kill_on_drop(true)`, and credential redaction.
- Canonical SHA-256 `mcp.lock.json` lockfiles, recursive breaking-change diffs with SemVer advice, multi-LLM schema compatibility checks (including opt-in `openai-strict`), token budget ceilings and PR deltas, invisible Unicode/ANSI/`ToolAnnotations` checks, and 17 deterministic rules.
- Terminal, sanitized Markdown, JSON, and SARIF 2.1.0 reporters, Criterion microbenchmarks, composite GitHub Action (`action.yml`), multi-OS CI, 5-target release pipeline with `SHA256SUMS` and SLSA provenance, and GitHub Pages landing site.

[0.3.2]: https://github.com/jrsimog/pactox/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/jrsimog/pactox/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/jrsimog/pactox/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jrsimog/pactox/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jrsimog/pactox/releases/tag/v0.1.0
