#!/usr/bin/env bash
# Build the bundle on Linux for the current architecture.
set -euo pipefail
[[ "$(uname -s)" == Linux ]]
binary=${1:-target/release/micloud-node}
out=${2:-micloud-node-rs-linux-$(uname -m).tar.gz}
"$binary" --version | grep -Fq 'micloud-node-rs '
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -m 0755 "$binary" "$stage/micloud-node"
install -m 0755 deploy/install-machine.sh "$stage/"
install -m 0644 deploy/micloud-node-rs.service "$stage/"
uname -m > "$stage/architecture"
(cd "$stage" && sha256sum micloud-node micloud-node-rs.service install-machine.sh architecture > SHA256SUMS)
tar -czf "$out" -C "$stage" micloud-node micloud-node-rs.service install-machine.sh architecture SHA256SUMS
sha256sum "$out"
