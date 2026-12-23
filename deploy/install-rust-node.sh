#!/usr/bin/env bash
# Entry point for a verified and extracted Linux bundle.
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
if [[ ${1-} == --upgrade ]]; then
    shift
    sha256sum -c SHA256SUMS >/dev/null
    exec bash ./upgrade-rust-node.sh "$@"
fi
api=${1:-legacy}
mode=${2:---check}
[[ $# -le 2 && ( $api == legacy || $api == snapshot ) && ( $mode == --check || $mode == --install ) ]] || {
    echo '用法 bash install-rust-node.sh [legacy|snapshot] [--check|--install]' >&2
    echo '已安装时使用 bash install-rust-node.sh --upgrade [--check]' >&2
    exit 64
}
sha256sum -c SHA256SUMS >/dev/null
[[ "$(<architecture)" == "$(uname -m)" ]] || { echo '安装包架构与本机不匹配。' >&2; exit 78; }
./micloud-node --version
read -rp 'Gateway 根域名（不带 /api，可省略 https://）> ' gateway
gateway=${gateway%/}
if [[ $gateway != *://* ]]; then gateway="https://$gateway"; fi
[[ $gateway =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || { echo 'Gateway 地址格式有误。' >&2; exit 64; }
read -rsp '机器 ID（数字，输入隐藏）> ' machine
printf '\n'
[[ $machine =~ ^[1-9][0-9]*$ ]] || { echo '机器 ID 必须为正整数，请勿填入令牌。' >&2; exit 64; }
read -rsp '机器令牌（输入隐藏）> ' token
printf '\n'
args=(--panel "$gateway" --token-stdin --machine-id "$machine" --machine-api "$api")
printf '%s\n' "$token" | bash ./install-machine.sh "${args[@]}" --check
if [[ $mode == --check ]]; then
    echo '预检完成。未安装服务，未申请证书，未修改 DNS。'
    exit 0
fi
read -rp '安装会启动或重启 Rust Node，按配置申请证书并启用全部监听。确认请输入 yes > ' confirm
[[ $confirm == yes ]] || exit 0
run=()
if (( EUID != 0 )); then sudo -v; run=(sudo -n); fi
printf '%s\n' "$token" | "${run[@]}" bash ./install-machine.sh "${args[@]}"
unset token
echo '请查看 journalctl -u micloud-node-rs -n 50，等待 configuration applied 并核对实际监听。'
