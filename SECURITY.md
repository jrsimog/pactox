# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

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
- Configuration parsing and CLI exit-code enforcement in `pactox-cli`

## Response Expectations

- Initial acknowledgment within 72 hours
- Triage and remediation timeline shared through the private advisory thread
- Coordinated disclosure once a patched release is published

## Privacy and Offline Guarantees

`pactox` is offline-first by default: it sends zero telemetry and makes no external network calls unless explicitly invoked against a remote MCP endpoint or inside GitHub Actions to fetch release binaries.
