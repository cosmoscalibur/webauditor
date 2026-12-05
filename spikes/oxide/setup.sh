#!/bin/sh
# Vendors browser_oxide 0.1.3 from the local cargo registry and applies the
# extra-CA patch (needed behind a TLS-inspecting proxy). Run once before building.
set -e
cd "$(dirname "$0")"
cargo fetch
SRC=$(ls -d "$HOME"/.cargo/registry/src/*/browser_oxide-0.1.3 | head -n 1)
rm -rf vendor
mkdir -p vendor
cp -r "$SRC" vendor/browser_oxide
rm -rf vendor/browser_oxide/tests vendor/browser_oxide/benches
(cd vendor/browser_oxide && patch -p1 < ../../patches/extra-ca.patch)
