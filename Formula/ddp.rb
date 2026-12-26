# frozen_string_literal: true

# Formula for ddp (updated automatically by .github/workflows/release.yml).
# Install directly from URL:
#   brew install https://raw.githubusercontent.com/vlln/ddp/master/Formula/ddp.rb
class Ddp < Formula
  desc "Verifiable Decision-Execution Provenance for AI coding agents"
  homepage "https://github.com/vlln/ddp"
  version "0.4.1"
  license "MIT"

  on_macos do
    on_intel do
      url "https://github.com/vlln/ddp/releases/download/v#{version}/ddp-x86_64-apple-darwin.tar.gz"
      sha256 "60d3594008000d93aaaf0668e891abdaa194b41e91edc643d67988d1af56dda5"
    end

    on_arm do
      url "https://github.com/vlln/ddp/releases/download/v#{version}/ddp-aarch64-apple-darwin.tar.gz"
      sha256 "fd3e9b26ea27d46571102fb58569b051e76139afc5d3d6b6feb6bfed90989191"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/vlln/ddp/releases/download/v#{version}/ddp-x86_64-unknown-linux-musl.tar.gz"
      sha256 "56aafeb62af5a6e1cd925f048cf62f5d6d6010c999794afbb468cca7f409b964"
    end

    on_arm do
      url "https://github.com/vlln/ddp/releases/download/v#{version}/ddp-aarch64-unknown-linux-musl.tar.gz"
      sha256 "2a016fae6189089892e52515911ea9ce094bfc2760028450d94632a22354991b"
    end
  end

  def install
    bin.install "ddp"
  end

  test do
    assert_match "ddp #{version}", shell_output("#{bin}/ddp --version")
  end
end
