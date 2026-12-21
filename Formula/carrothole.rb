# typed: false
# frozen_string_literal: true

class Carrothole < Formula
  desc "Post-quantum encrypted tunnels over Bunny CDN"
  homepage "https://github.com/zimme/carrothole"
  version "1.0.0-rc.31"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/zimme/carrothole/releases/download/1.0.0-rc.31/carrothole-darwin-arm64.tar.gz"
      sha256 "99a1a53fc71ab881684fdb7be8ee69bda2b072eacb1e713f3d063e3c8373920f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/zimme/carrothole/releases/download/1.0.0-rc.31/carrothole-linux-arm64.tar.gz"
      sha256 "c40f9d5d3339bcdd210cfbbfcb6199dea18748bec29b575796a93dcc48209b80"
    end
    on_intel do
      url "https://github.com/zimme/carrothole/releases/download/1.0.0-rc.31/carrothole-linux-amd64.tar.gz"
      sha256 "ff157792d20d58377167957ab6cb8b42f199b806b81b496572976eba8bf813bc"
    end
  end

  def install
    bin.install "carrothole"
    bin.install "carrothole-controller" if File.exist?("carrothole-controller")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/carrothole --version")
  end
end
