class Pactox < Formula
  desc "All-in-one Rust auditor for MCP contracts, schema compatibility, token budgets, and security"
  homepage "https://jrsimog.github.io/pactox/"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-apple-darwin.tar.gz"
      sha256 "5b43d60db0a9370b4e01ce674edaca51ae087e2c8f75d5ca1403ca0e25b13b21"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-apple-darwin.tar.gz"
      sha256 "83301f0f0b99877e1d873d57f66d7abb9cbb5567c60472eaa22a139ed98e0513"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "c9bb28dc54b14f327e6f10220e9ce452e3099c30e0984f090ccac574d7ce270c"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b14b2feee9e74a620297948854f5b1090cba1db558c11110a59ad32d3f9b2c04"
    end
  end

  def install
    bin.install "pactox"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pactox --version")
  end
end
