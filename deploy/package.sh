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
install -m 0755 deploy/install-machine.sh deploy/install-rust-node.sh deploy/upgrade-rust-node.sh "$stage/"
install -m 0644 deploy/micloud-node-rs.service "$stage/"
install -m 0644 deploy/micloud-observe.py "$stage/"
install -m 0644 deploy/network.example.json MACHINE-RUST.md "$stage/"
# Include the MPL-2.0 modules, local adjustments and license in binary distributions.
tar -czf "$stage/rust-xhttp-source.tar.gz" crates/rust-xhttp/{Cargo.toml,LICENSE,src}
uname -m > "$stage/architecture"
files=(micloud-node micloud-node-rs.service install-machine.sh install-rust-node.sh upgrade-rust-node.sh architecture micloud-observe.py rust-xhttp-source.tar.gz network.example.json MACHINE-RUST.md)
(cd "$stage" && sha256sum "${files[@]}" > SHA256SUMS)
tar -czf "$out" -C "$stage" "${files[@]}" SHA256SUMS
sha256sum "$out"
