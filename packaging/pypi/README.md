# pactox

<!-- mcp-name: io.github.jrsimog/pactox -->

Zero-dependency Python wrapper for the official **pactox** static Rust binary: an offline-first auditor for Model Context Protocol (MCP) servers.

- Live `stdio` and Streamable HTTP/SSE capture (with legacy HTTP+SSE fallback)
- Canonical `mcp.lock.json` lockfiles and breaking-change diffs with SemVer advice
- Multi-LLM JSON Schema compatibility checks (`claude`, `gemini`, `openai`, `openai-strict`, `cursor`, `vscode`)
- PR token budgets, anti-rug-pull security scans, and SARIF 2.1.0 output

## Usage

```bash
# Run without installing globally
uvx pactox check --stdio "./my-mcp-server mcp"

# Or install with pip
pip install pactox
pactox --version
```

## Security

On first run, this wrapper downloads the pinned release archive matching the package version from `https://github.com/jrsimog/pactox/releases`, validates every redirect host over HTTPS, verifies the SHA-256 checksum against `SHA256SUMS` using constant-time comparison, safely extracts only the `pactox` binary, and executes it directly.

## Environment Variables

- `PACTOX_BINARY_PATH`: use a local `pactox` binary and skip downloading.
- `PACTOX_CACHE_DIR`: override the directory used to cache the verified binary.

## Links

- Repository: https://github.com/jrsimog/pactox
- Documentation: https://jrsimog.github.io/pactox/
- GitHub Marketplace: https://github.com/marketplace/actions/pactox
- License: MIT OR Apache-2.0
