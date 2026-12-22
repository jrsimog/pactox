# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` | Security fixes |
| `0.1.x` | No |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, open a private report using GitHub Security Advisories:

- https://github.com/jrsimog/pactox/security/advisories/new

Include as much detail as possible:

- Affected component (`pactox-core`, `pactox-transport`, `pactox-cli`, `action.yml`, or workflow)
- Version or commit SHA
- Minimal reproduction steps or proof-of-concept snapshot
- Expected versus actual behavior

## Scope

Security reports are welcome for:

- Subprocess handling, argument parsing, timeouts, or credential redaction in `pactox-transport`
- Report sanitization (Markdown, SARIF 2.1.0) or rule bypasses in `pactox-core`
- Shell injection, checksum verification, or permission issues in `action.yml` and CI workflows
- Configuration parsing, `pactox mcp` stdio server, `pactox lsp` server, `pactox fix`, and CLI exit-code enforcement in `pactox-cli`
- Opt-in BYOK AI HTTP client (`pactox-transport::ai`) credential handling, redirect blocking, and response bounds
- Shell installers (`docs/install.sh`, `docs/install.ps1`) and binary wrappers (`packaging/npm`, `packaging/pypi`)

## Response Expectations

- Initial acknowledgment within 72 hours
- Triage and remediation timeline shared through the private advisory thread
- Coordinated disclosure once a patched release is published

## Privacy and Offline Guarantees

`pactox` is offline-first by default: it sends zero telemetry and makes no external network calls unless explicitly invoked against a remote MCP endpoint, with opt-in `--ai-audit`, inside GitHub Actions, or via installers/wrappers fetching checksum-verified release binaries. Both `pactox mcp` and `pactox lsp` run strictly locally over bounded `stdio` with zero outbound network calls.
