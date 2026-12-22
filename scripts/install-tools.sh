#!/bin/sh
set -eu
case "$(uname -sm)" in
  "Linux x86_64") arch=amd64 ;;
  "Linux aarch64") arch=arm64 ;;
  *) echo "Linux amd64 or arm64 required" >&2; exit 2 ;;
esac
checks=$(realpath "$(dirname "$0")/checksums.txt")
mkdir -p "$1"
cd "$1"
archive="scanner-linux-$arch.tar.gz"
if [ -n "${SCANNER_ARCHIVE_DIR:-}" ]; then
  cp "$SCANNER_ARCHIVE_DIR/$archive" "$archive"
else
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
  "https://github.com/cloudon-one/git-security-scanner-public/releases/download/v3.0.0/$archive" -o "$archive"
fi
grep "  $archive$" "$checks" | sha256sum --check --strict -
tar -xzf "$archive" gitleaks trivy
