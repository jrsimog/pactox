# pactox

Zero-dependency npm wrapper for the official **pactox** static Rust binary: an offline-first auditor for Model Context Protocol (MCP) servers.

- Live `stdio` and Streamable HTTP/SSE capture (with legacy HTTP+SSE fallback)
- Canonical `mcp.lock.json` lockfiles and breaking-change diffs with SemVer advice
- Multi-LLM JSON Schema compatibility checks (`claude`, `gemini`, `openai`, `openai-strict`, `cursor`, `vscode`)
- PR token budgets, anti-rug-pull security scans, and SARIF 2.1.0 output

## Usage

```bash
# Run without installing globally
npx pactox check --stdio "./my-mcp-server mcp"

# Or install globally
npm install -g pactox
pactox --version
```

## Security

On install (or first run), this wrapper downloads the pinned release archive matching `package.json` from `https://github.com/jrsimog/pactox/releases`, verifies the SHA-256 checksum against `SHA256SUMS` using constant-time comparison, restricts redirects to GitHub release hosts over HTTPS, and executes the native binary directly.

## Environment Variables

- `PACTOX_BINARY_PATH`: use a local `pactox` binary and skip downloading.
- `PACTOX_CACHE_DIR`: override the directory used to cache the verified binary.
- `PACTOX_SKIP_DOWNLOAD`: set to `1` or `true` to skip downloading during `npm install`.

## Links

- Repository: https://github.com/jrsimog/pactox
- Documentation: https://jrsimog.github.io/pactox/
- GitHub Marketplace: https://github.com/marketplace/actions/pactox
- License: MIT OR Apache-2.0
