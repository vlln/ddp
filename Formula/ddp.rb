# frozen_string_literal: true

# Formula for ddp. The release workflow updates version and sha256 entries from the
# published release's checksums.txt automatically on every v* tag release.
# Install directly from URL:
#   brew install https://raw.githubusercontent.com/vlln/ddp/master/Formula/ddp.rb
class Ddp < Formula
  desc "Verifiable Decision-Execution Provenance for AI coding agents"
  homepage "https://github.com/vlln/ddp"
  version "0.4.1"
  license "MIT"

  # SHA-256 values are populated by .github/workflows/release.yml after release v0.4.1 publishes.

  def install
    bin.install "ddp"
  end

  test do
    assert_match "ddp #{version}", shell_output("#{bin}/ddp --version")
  end
end
