#!/usr/bin/env bash
# Run from a trusted release bundle. The machine token is read only from stdin.
set -euo pipefail
umask 077
[[ $# -ge 5 && $1 == --panel && $3 == --token-stdin && $4 == --machine-id ]] || exit 64
gateway=$2
machine=$5
shift 5
api=snapshot
explicit=no
if [[ ${1-} == --machine-api ]]; then
    [[ ${2-} == legacy || ${2-} == snapshot ]] || exit 64
    api=$2
    explicit=yes
    shift 2
fi
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || exit 64
[[ "$machine" =~ ^[1-9][0-9]*$ && "$gateway" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]] || exit 64
IFS= read -r token
[[ "$token" =~ ^[a-zA-Z0-9._~-]+$ ]] || exit 64
cd -- "$(dirname -- "$0")"
[[ "$(<architecture)" == "$(uname -m)" ]] || exit 78
sha256sum -c SHA256SUMS >/dev/null
if [[ ${1-} == --check ]]; then
    export MICLOUD_GATEWAY="$gateway" MICLOUD_MACHINE_ID="$machine" MICLOUD_MACHINE_API="$api" MICLOUD_TOKEN="$token"
    unset token
    exec ./micloud-node --check
fi
[[ $EUID == 0 ]] || exit 77
for unit in micloud-node.service xboard-node.service; do
    if systemctl is-active --quiet "$unit"; then
        echo "An older node is still active. Migrate its ports before deploying." >&2
        exit 73
    fi
done
conf=/etc/micloud-node-rs
install -d -m 0700 "$conf"
if [[ -f $conf/machine.env ]] && ! grep -Fxq "MICLOUD_MACHINE_ID=$machine" "$conf/machine.env"; then
    echo "Refusing to replace an existing machine identity." >&2
    exit 73
fi
if [[ $explicit == no && -f $conf/machine.env ]] && grep -Fxq 'MICLOUD_MACHINE_API=legacy' "$conf/machine.env"; then
    echo "Existing legacy installation. Specify --machine-api legacy or --machine-api snapshot." >&2
    exit 73
fi
if [[ -f $conf/local.env ]] && grep -Eq '^[[:space:]]*MICLOUD_(GATEWAY|MACHINE_ID|TOKEN|MACHINE_API)[[:space:]]*=' "$conf/local.env"; then
    echo "Remove machine identity or API overrides from local.env before installing." >&2
    exit 73
fi
install -m 0755 micloud-node /usr/local/bin/micloud-node-rs.new
/usr/local/bin/micloud-node-rs.new --version | grep -Fq 'micloud-node-rs ' || exit 78
printf '%s\n' "MICLOUD_GATEWAY=$gateway" "MICLOUD_MACHINE_ID=$machine" "MICLOUD_MACHINE_API=$api" "MICLOUD_TOKEN=$token" > "$conf/machine.env.new"
unset token
mv -f "$conf/machine.env.new" "$conf/machine.env"
mv -f /usr/local/bin/micloud-node-rs.new /usr/local/bin/micloud-node-rs
install -m 0644 micloud-node-rs.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable micloud-node-rs.service
systemctl restart micloud-node-rs.service
systemctl is-active --quiet micloud-node-rs.service
