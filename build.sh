#!/usr/bin/env bash
# Builds the helper for every supported platform and packages the Burp extension.
# Result: target/chameleon.jar
set -euo pipefail
cd "$(dirname "$0")"
VERSION=1.0.2
RES=src/main/resources/helper
for t in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${t%/*}; arch=${t#*/}
  out="$RES/$os-$arch/chameleon-helper"
  [ "$os" = windows ] && out="$out.exe"
  mkdir -p "$(dirname "$out")"
  echo "helper $os/$arch"
  (cd helper && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "../$out" .)
done
mvn -q -DskipTests package
ls -la target/chameleon.jar
