class Pactox < Formula
  desc "All-in-one Rust auditor for MCP contracts, schema compatibility, token budgets, and security"
  homepage "https://jrsimog.github.io/pactox/"
  version "0.3.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-apple-darwin.tar.gz"
      sha256 "24c8830e319424325c63c1038cb31621df6e13915bdbf050e0137d61db1e260e"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-apple-darwin.tar.gz"
      sha256 "a2bc181d7ca1eb6fccd131d8d6682979be21ea623dea2a8b039f221252de6bbe"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "daa56407905c94f6df4862fb91fbb404b58b0726984f4a23c6a5d568a6075ecf"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "c692cbc99ae147b2e3c786cd6e5393046492347652347baf07ba30331f030bd1"
    end
  end

  def install
    bin.install "pactox"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pactox --version")
  end
end
