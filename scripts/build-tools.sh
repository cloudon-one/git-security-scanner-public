#!/bin/sh
# Build the release binaries on Linux from checksum-pinned source snapshots.
set -eu
[ "$(go env GOVERSION)" = go1.27.5 ] || { echo "Go 1.27.5 required" >&2; exit 1; }
export CGO_ENABLED=0 GOTOOLCHAIN=local
out="$PWD/.tools"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
source_archive() {
  curl -fsSL --retry 3 "https://codeload.github.com/$1/tar.gz/refs/tags/$2" -o source.tgz
  echo "$3  source.tgz" | sha256sum -c -
  tar -xzf source.tgz
}
source_archive gitleaks/gitleaks v8.30.1 e90fb266d75837e75894c778bf594ab8e2787f12dce5a62651f21b893eaf9abb
source_archive aquasecurity/trivy v0.77.0 88eea432e845c9737c1954e2169c28bf70a3d30743d3c99e4d7b13677b37612f
(cd gitleaks-8.30.1 && go get github.com/klauspost/compress@v1.20.3 golang.org/x/crypto@v0.59.0 golang.org/x/text@v0.44.0 github.com/nwaples/rardecode/v2@v2.2.0 github.com/ulikunitz/xz@v0.5.15 github.com/mholt/archives@v0.1.5)
(cd trivy-0.77.0 && go get golang.org/x/net@v0.64.0)
for arch in "${@:-$(go env GOARCH)}"; do
  case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
  mkdir -p "$out/$arch"
  (cd gitleaks-8.30.1 && GOARCH=$arch go build -buildvcs=false -mod=mod -tags gore2regex -trimpath -ldflags '-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1' -o "$out/$arch/gitleaks" .)
  (cd trivy-0.77.0 && GOARCH=$arch go build -buildvcs=false -mod=mod -trimpath -ldflags '-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0' -o "$out/$arch/trivy" ./cmd/trivy)
done
