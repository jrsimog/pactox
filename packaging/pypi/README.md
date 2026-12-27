# pactox

<!-- mcp-name: io.github.jrsimog/pactox -->

Zero-dependency Python wrapper for the official **pactox** static Rust binary: an offline-first auditor for Model Context Protocol (MCP) servers.

- 27 built-in rules plus custom declarative TOML rules (`--rules`, `PX-CUST-*`)
- Live `stdio` and Streamable HTTP/SSE capture (with legacy HTTP+SSE fallback)
- Multi-server `pactox scan --mcp-config` with cross-server shadowing detection (`PX-SEC-005`)
- Safe `pactox smoke --execute --conformance` probes (`PX-CONF-001..006`) and zero-config `pactox demo`
- Deterministic `pactox fix`, zero-dependency `pactox lsp`, offline HTML dashboards, opt-in BYOK `--ai-audit`, built-in `pactox mcp`, and SARIF 2.1.0 output

## Usage

```bash
# Run without installing globally
uvx pactox check --stdio "./my-mcp-server mcp"

# Or install with pip
pip install pactox
pactox --version
```

## Use as an MCP Server (`pactox mcp`)

[![Install in VS Code](https://img.shields.io/badge/VS_Code-Install_Server-0098FF?style=flat-square&logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect/mcp/install?name=pactox&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22pactox%22%2C%22mcp%22%5D%7D)
[![Install in VS Code Insiders](https://img.shields.io/badge/VS_Code_Insiders-Install_Server-24bfa5?style=flat-square&logo=visualstudiocode&logoColor=white)](https://insiders.vscode.dev/redirect/mcp/install?name=pactox&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22pactox%22%2C%22mcp%22%5D%7D)

VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "pactox": {
      "type": "stdio",
      "command": "uvx",
      "args": ["pactox", "mcp"]
    }
  }
}
```

Claude Code, Claude Desktop, or Cursor (`.mcp.json`):

```json
{
  "mcpServers": {
    "pactox": {
      "command": "uvx",
      "args": ["pactox", "mcp"]
    }
  }
}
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
- Support: https://ko-fi.com/jrsimog | https://paypal.me/jrsimog
- License: MIT OR Apache-2.0
