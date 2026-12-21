class Pactox < Formula
  desc "All-in-one Rust auditor for MCP contracts, schema compatibility, token budgets, and security"
  homepage "https://jrsimog.github.io/pactox/"
  version "0.2.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-apple-darwin.tar.gz"
      sha256 "a94e0f7c709d64fb6cac0746d058c4d08eeb626002d4805517146d15b1346533"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-apple-darwin.tar.gz"
      sha256 "dcd81a919ed16c0e93f8cddceaaffc8fbb227197d2a768ee792832caff466334"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "c643be934d4b073b238697e59a2095fc442b06efa87dfb44cb606c1aacfcb632"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "331f655410ba4b09d2fe9c96584246956129a5dd886fbd5fef4c4e655c4a01f1"
    end
  end

  def install
    bin.install "pactox"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pactox --version")
  end
end
