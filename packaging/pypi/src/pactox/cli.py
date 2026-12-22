"""CLI launcher forwarding arguments and exit codes to the verified pactox binary."""

from __future__ import annotations

import subprocess
import sys

from pactox.installer import ensure_binary


def main(argv: list[str] | None = None) -> int:
    """Ensure the native pactox binary exists and execute it with ``argv``."""
    args = sys.argv[1:] if argv is None else argv
    try:
        binary_path = ensure_binary()
    except Exception as exc:
        print(f"pactox: {exc}", file=sys.stderr)
        return 2

    try:
        completed = subprocess.run([str(binary_path), *args], check=False)
    except OSError as exc:
        print(f"pactox: failed to execute binary ({exc})", file=sys.stderr)
        return 2
    return int(completed.returncode)
