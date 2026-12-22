"""Unit and optional live integration tests for the pactox PyPI wrapper."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PYPI_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PYPI_DIR.parents[1]
SRC_DIR = PYPI_DIR / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pactox import __version__
from pactox.installer import (
    ALLOWED_REDIRECT_HOSTS,
    build_release_urls,
    get_cache_binary_path,
    parse_sha256sums,
    resolve_target,
    validate_download_url,
    verify_sha256,
)


class InstallerTests(unittest.TestCase):
    def test_resolve_target_maps_all_five_platforms(self) -> None:
        self.assertEqual(
            resolve_target("Linux", "x86_64"),
            {"target": "x86_64-unknown-linux-gnu", "ext": "tar.gz", "bin": "pactox"},
        )
        self.assertEqual(
            resolve_target("Linux", "aarch64"),
            {"target": "aarch64-unknown-linux-gnu", "ext": "tar.gz", "bin": "pactox"},
        )
        self.assertEqual(
            resolve_target("Darwin", "arm64"),
            {"target": "aarch64-apple-darwin", "ext": "tar.gz", "bin": "pactox"},
        )
        self.assertEqual(
            resolve_target("Darwin", "x86_64"),
            {"target": "x86_64-apple-darwin", "ext": "tar.gz", "bin": "pactox"},
        )
        self.assertEqual(
            resolve_target("Windows", "AMD64"),
            {"target": "x86_64-pc-windows-msvc", "ext": "zip", "bin": "pactox.exe"},
        )

    def test_resolve_target_rejects_unsupported_platform(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "cargo install pactox"):
            resolve_target("FreeBSD", "amd64")

    def test_build_release_urls_pins_semver_tag(self) -> None:
        urls = build_release_urls(__version__, resolve_target("Linux", "x86_64"))
        self.assertEqual(urls["tag"], f"v{__version__}")
        self.assertEqual(
            urls["archive_url"],
            f"https://github.com/jrsimog/pactox/releases/download/v{__version__}/pactox-x86_64-unknown-linux-gnu.tar.gz",
        )
        with self.assertRaises(ValueError):
            build_release_urls("latest", resolve_target("Linux", "x86_64"))
        with self.assertRaises(ValueError):
            build_release_urls("0.3.0\n", resolve_target("Linux", "x86_64"))
        rc_urls = build_release_urls("0.3.0-rc-1", resolve_target("Linux", "x86_64"))
        self.assertEqual(rc_urls["tag"], "v0.3.0-rc-1")

    def test_parse_sha256sums_handles_valid_and_invalid_entries(self) -> None:
        digest_a = "a" * 64
        digest_b = "B" * 64
        content = "\n".join(
            [
                f"{digest_a}  pactox-x86_64-unknown-linux-gnu.tar.gz",
                f"{digest_b} *pactox-aarch64-apple-darwin.tar.gz",
            ]
        )
        self.assertEqual(
            parse_sha256sums(content, "pactox-x86_64-unknown-linux-gnu.tar.gz"),
            digest_a,
        )
        self.assertEqual(
            parse_sha256sums(content, "pactox-aarch64-apple-darwin.tar.gz"),
            "b" * 64,
        )
        with self.assertRaisesRegex(ValueError, "Checksum entry not found"):
            parse_sha256sums(content, "missing.tar.gz")

    def test_verify_sha256_accepts_match_and_rejects_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = Path(tmp) / "payload.bin"
            data = b"pactox pypi verification payload"
            payload.write_bytes(data)
            expected = hashlib.sha256(data).hexdigest()

            self.assertEqual(verify_sha256(payload, expected), expected)
            with self.assertRaisesRegex(ValueError, "SHA-256 verification failed"):
                verify_sha256(payload, "0" * 64)
            with self.assertRaisesRegex(ValueError, "Malformed expected SHA-256"):
                verify_sha256(payload, "bad")

    def test_validate_download_url_enforces_https_and_allowlist(self) -> None:
        for host in ALLOWED_REDIRECT_HOSTS:
            url = f"https://{host}/jrsimog/pactox/releases/download/v{__version__}/file"
            self.assertEqual(validate_download_url(url), url)
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            validate_download_url("http://github.com/jrsimog/pactox")
        with self.assertRaisesRegex(ValueError, "untrusted host"):
            validate_download_url("https://evil.example.com/pactox")

    def test_get_cache_binary_path_honors_env_override(self) -> None:
        custom = Path(tempfile.gettempdir()) / "pactox-custom-cache"
        resolved = get_cache_binary_path(
            version=__version__,
            target_info=resolve_target("Linux", "x86_64"),
            env={"PACTOX_CACHE_DIR": str(custom)},
        )
        self.assertEqual(
            resolved,
            custom / f"v{__version__}" / "x86_64-unknown-linux-gnu" / "pactox",
        )

    def test_versions_match_workspace_cargo_toml(self) -> None:
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        cargo_match = re.search(
            r'^\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"',
            cargo_toml,
            re.MULTILINE,
        )
        self.assertIsNotNone(cargo_match)
        workspace_version = cargo_match.group(1)

        pyproject = (PYPI_DIR / "pyproject.toml").read_text(encoding="utf-8")
        py_match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
        self.assertIsNotNone(py_match)

        self.assertEqual(__version__, workspace_version)
        self.assertEqual(py_match.group(1), workspace_version)

        import json
        server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_json["version"], workspace_version)

    def test_licenses_match_repo_root(self) -> None:
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            self.assertEqual(
                (PYPI_DIR / name).read_text(encoding="utf-8"),
                (REPO_ROOT / name).read_text(encoding="utf-8"),
            )

    @unittest.skipUnless(os.environ.get("PACTOX_TEST_LIVE") == "1", "live test disabled")
    def test_live_download_verifies_sha256_and_runs_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "PACTOX_CACHE_DIR": tmp}
            env["PYTHONPATH"] = str(SRC_DIR)
            completed = subprocess.run(
                [sys.executable, "-m", "pactox", "--version"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout.strip(), f"pactox {__version__}")


if __name__ == "__main__":
    unittest.main()
