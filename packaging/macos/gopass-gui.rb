# Homebrew Cask template for gopass-gui (universal macOS arm64 + amd64).
#
# During a release, replace __VERSION__ and __SHA256__ with the published
# version (without leading "v") and the SHA-256 digest of the DMG
# from gopass-gui_<version>_SHA256SUMS.
cask "gopass-gui" do
  version "__VERSION__"
  sha256 "__SHA256__"

  url "https://github.com/gopasspw/gopass-gui/releases/download/v#{version}/gopass-gui-#{version}-darwin-universal.dmg",
      verified: "github.com/gopasspw/gopass-gui/"
  name "gopass"
  desc "Cross-platform desktop password manager for gopass"
  homepage "https://www.gopass.pw/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :ventura"

  app "gopass.app"
  binary "#{appdir}/gopass.app/Contents/MacOS/gopass-gui"

  # Removes non-secret GUI layout preferences and macOS caches only.
  # Password stores (~/.local/share/gopass) and gopass config (~/.config/gopass)
  # are intentionally preserved.
  zap trash: [
    "~/Library/Caches/pw.gopass.GopassGUI",
    "~/Library/Preferences/fyne/pw.gopass.GopassGUI",
    "~/Library/Preferences/pw.gopass.GopassGUI.plist",
    "~/Library/Saved Application State/pw.gopass.GopassGUI.savedState",
  ]
end
