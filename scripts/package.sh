#!/usr/bin/env bash
set -euo pipefail
mkdir -p dist
for arch in "$@"; do
  tar --sort=name --owner=0 --group=0 --mtime=@0 --mode=0755 -C ".tools/$arch" \
      -cf - gitleaks trivy | gzip -n -1 > "dist/scanner-linux-$arch.tar.gz"
done
(cd dist && sha256sum scanner-linux-*.tar.gz)
