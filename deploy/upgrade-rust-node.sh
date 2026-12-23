#!/usr/bin/env bash
# Upgrade an existing machine installation. systemd alone reads the credentials.
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
unit=micloud-node-rs.service
bin=/usr/local/bin/micloud-node-rs
conf=/etc/micloud-node-rs
wait_seconds=180

fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || fail '用法 bash install-rust-node.sh --upgrade [--check]'
(( EUID == 0 )) || fail '请使用 root 或 sudo 运行升级。'
sha256sum -c SHA256SUMS >/dev/null
[[ "$(<architecture)" == "$(uname -m)" ]] || fail '安装包与服务器架构不匹配。'
[[ -s "$conf/machine.env" && -f "$bin" && -x "$bin" && ! -L "$bin" ]] ||
    fail '未找到标准 Rust Node 安装及配置。首次安装请使用 --install。'
exec 9>/run/lock/micloud-node-rs-upgrade.lock
flock -n 9 || fail '另一个升级任务正在运行。'
property() { systemctl show "$unit" -p "$1" --value; }
[[ "$(property LoadState)" == loaded && "$(property ExecStart)" == *"path=$bin ;"* ]] ||
    fail 'systemd 服务不存在或启动路径与标准安装不一致。'
files=$(property EnvironmentFiles)
[[ "$files" == *"$conf/machine.env "* && "$files" == *"$conf/local.env "* ]] ||
    fail '该服务的环境文件与标准安装不一致，未切换。'

candidate=$(mktemp "$bin.new.XXXXXXXX")
backup=
restore=no
cleanup() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    set +e
    if [[ $restore == yes ]]; then
        rc=1
        if mv -fT -- "$backup" "$bin"; then
            echo '已恢复原程序。' >&2
            if [[ $state == active ]]; then
                if systemctl restart "$unit" && systemctl is-active --quiet "$unit"; then
                    echo '原服务已重启，请核对节点监听。' >&2
                else
                    echo '原服务重启失败，请检查 systemctl status micloud-node-rs。' >&2
                fi
            fi
        else
            printf '自动回退失败，原程序保留在 %s\n' "$backup" >&2
        fi
    fi
    rm -f -- "$candidate"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
install -m 0755 micloud-node "$candidate"
cmp -s micloud-node "$candidate" || fail '新程序复制校验失败。'
"$candidate" --version

# Do not source systemd EnvironmentFiles in a root shell, pass tokens on argv,
# or copy them into the backup. Keep the check separate from the live service.
echo '正在用原配置预检，当前服务不受影响。'
if ! systemd-run --quiet --wait --collect --pipe \
    -p DynamicUser=yes -p NoNewPrivileges=yes -p ProtectHome=yes \
    -p ProtectSystem=strict -p PrivateTmp=yes -p RuntimeMaxSec=100s \
    -p "EnvironmentFile=$conf/machine.env" -p "EnvironmentFile=-$conf/local.env" \
    "$candidate" --check </dev/null 2>&1 |
    grep -E '^configuration valid \(check only,' >/dev/null; then
    fail '预检失败，未切换。请检查 Gateway、机器配置、网络策略文件权限及 systemd-run。'
fi
echo '原配置预检通过。'
if [[ $# == 1 ]]; then exit 0; fi
state=$(property ActiveState)
[[ $state == active || $state == inactive ]] || fail '服务正在切换或处于失败状态，未替换。'
if cmp -s "$candidate" "$bin"; then
    echo '已安装相同程序，无需重复升级。'
    exit 0
fi

# All renames are on the same filesystem. Never touch state, unit or env files.
backup=$(mktemp "$bin.previous.XXXXXXXX")
cp -p -- "$bin" "$backup"
cmp -s "$bin" "$backup" || fail '备份校验失败，未切换。'
printf '原程序备份 %s\n' "$backup"
old_id=$(property InvocationID)
[[ "$(property ActiveState)" == "$state" ]] || fail '服务状态已变化，未切换。'
restore=yes
mv -fT -- "$candidate" "$bin"
if [[ $state == inactive ]]; then
    restore=no
    echo '已升级，原服务处于停止状态，未启动。'
    exit 0
fi

systemctl restart "$unit"
new_id=$(property InvocationID)
[[ $new_id =~ ^[0-9a-f]{32}$ && $new_id != "$old_id" ]] || fail '未取得新服务启动标识。'
# An active process alone does not mean the Gateway config and listeners loaded.
echo '等待本次启动加载配置并启用监听。'
deadline=$((SECONDS + wait_seconds))
while (( SECONDS < deadline )); do
    if ! systemctl is-active --quiet "$unit" || [[ "$(property InvocationID)" != "$new_id" ]]; then
        fail '新进程退出或重复启动。'
    fi
    if journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$new_id" |
        grep -E '^configuration applied, active landing nodes \[' >/dev/null; then
        [[ "$(property InvocationID)" == "$new_id" ]] && systemctl is-active --quiet "$unit" ||
            fail '配置加载后进程异常退出。'
        restore=no
        echo '升级成功，服务已应用配置。机器身份、API 模式、证书和状态目录已保留。'
        exit 0
    fi
    sleep 2
done
fail '等待配置生效超时，或无法从 journal 确认本次启动。'
