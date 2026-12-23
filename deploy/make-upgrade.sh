#!/usr/bin/env bash
# Create a single-file upgrade from the same verified bundle used for installs.
set -euo pipefail
[[ $# == 2 && -s $1 && ! $1 -ef $2 ]] || exit 64
bundle=$1
out=$2
hash=$(sha256sum < "$bundle")
size=$(stat -c %s -- "$bundle")
{
    printf '%s\n' '#!/usr/bin/env bash' 'set +x' 'set -euo pipefail' 'umask 077'
    printf 'size=%s\nexpected=%s\n' "$size" "${hash%% *}"
    cat <<'UPGRADE'
(
    [[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || { echo '仅支持 --check 或无参数升级。' >&2; exit 64; }
    (( EUID == 0 )) || { echo '请使用 root 或 sudo bash 运行升级。' >&2; exit 77; }
    work=$(mktemp -d /var/tmp/micloud-upgrade.XXXXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    tail -c "$size" -- "$0" > "$work/bundle.tar.gz"
    cd "$work"
    printf '%s  bundle.tar.gz\n' "$expected" | sha256sum -c - >/dev/null
    tar --no-same-owner -xzf bundle.tar.gz
    bash ./install-rust-node.sh --upgrade "$@"
)
exit $?
UPGRADE
    cat -- "$bundle"
} > "$out"
chmod 0755 "$out"
sha256sum "$out"
