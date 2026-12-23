"""Offline upgrade regression. All paths and systemd commands are fixtures."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_script(path, text):
    path.write_text("#!/bin/bash\nset -eu\n" + text)
    path.chmod(0o755)


def main(artifact, root):
    bundle = root / "bundle"
    bundle.mkdir()
    # Extract the embedded archive without running its privileged entry point.
    data = artifact.read_bytes()
    size = int(data.split(b"\n", 6)[4].split(b"=")[1])
    expected = data.split(b"\n", 6)[5].split(b"=")[1].decode()
    assert hashlib.sha256(data[-size:]).hexdigest() == expected
    subprocess.run(["tar", "-xzf", "-"], cwd=bundle, input=data[-size:], check=True)
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=bundle, check=True,
                   stdout=subprocess.DEVNULL)
    exe = root / "micloud-node-rs"
    original = b"previous release"
    exe.write_bytes(original)
    exe.chmod(0o755)
    machine = root / "machine.env"
    local = root / "local.env"
    secret = "synthetic-test-token"
    machine.write_text("MICLOUD_MACHINE_ID=7\nMICLOUD_MACHINE_API=legacy\n"
                       "MICLOUD_TOKEN=" + secret + "\n")
    local.write_text("MICLOUD_BIND=127.0.0.1\nTEST=$(touch " + str(root / "unsafe") + ")\n")
    before = digest(machine), digest(local)
    upgrade = bundle / "upgrade-rust-node.sh"
    source = upgrade.read_text()
    for old, new in [
        ("(( EUID == 0 ))", "true"), ("/usr/local/bin/micloud-node-rs", str(exe)),
        ("/etc/micloud-node-rs", str(root)), ("/run/lock/", str(root) + "/"),
        ("wait_seconds=180", "wait_seconds=1"), ("sleep 2", "sleep 0.05")
    ]:
        assert old in source
        source = source.replace(old, new)
    upgrade.write_text(source)
    manifest = bundle / "SHA256SUMS"
    lines = [f"{digest(bundle / path)}  {path}\n"
             for path in (line.split()[1] for line in manifest.read_text().splitlines())]
    manifest.write_text("".join(lines))
    # Use the original self-extractor with only its root guard and test paths changed.
    header = data[:-size].decode().replace("(( EUID == 0 ))", "true")
    header = header.replace("/var/tmp/", str(root) + "/")
    payload = subprocess.check_output(["tar", "-czf", "-", "."], cwd=bundle)
    run = root / "fixture.run"
    run.write_bytes(header.replace(f"size={size}", f"size={len(payload)}")
                    .replace(expected, hashlib.sha256(payload).hexdigest()).encode() + payload)
    tools = root / "commands"
    tools.mkdir()
    write_script(tools / "systemctl", """
case $1 in
 show)
   case $4 in
     LoadState) echo loaded ;;
     ExecStart) echo "{ path=$D/micloud-node-rs ; }" ;;
     EnvironmentFiles) echo "$D/machine.env (ignore_errors=no) $D/local.env (ignore_errors=yes)" ;;
     ActiveState) echo "$STATE" ;;
     InvocationID) cat "$D/id" ;;
     *) exit 9 ;;
   esac ;;
 is-active) exit 0 ;;
 restart)
    echo restart >> "$D/restarts"
    printf "%032d\\n" "$(wc -l < "$D/restarts")" > "$D/id"
    if [[ $CASE == restart-fail && $(wc -l < "$D/restarts") == 1 ]]; then exit 1; fi ;;
 *) exit 10 ;;
esac
""")
    write_script(tools / "systemd-run", """
[[ "$*" == *"EnvironmentFile=$D/machine.env"* ]]
[[ "$*" == *"EnvironmentFile=-$D/local.env"* ]]
[[ "$*" == *" --check" && "$*" != *synthetic-test-token* ]]
if [[ $CASE == precheck-fail ]]; then echo synthetic-test-token >&2; exit 1; fi
echo 'configuration valid (check only, no listeners, monitoring or billing)'
""")
    write_script(tools / "journalctl", """
[[ "$*" == *"_SYSTEMD_INVOCATION_ID=$(cat "$D/id")"* ]] || exit 1
if [[ $CASE != no-ready ]]; then echo 'configuration applied, active landing nodes [454]'; fi
""")
    restarts = root / "restarts"

    def test(name, success=True, count=0, state="active", args=()):
        restarts.write_text("")
        (root / "id").write_text("0" * 32 + "\n")
        env = dict(PATH=f"{tools}:/usr/bin:/bin", D=str(root), STATE=state, CASE=name)
        proc = subprocess.run(["bash", run, *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=15)
        assert secret not in proc.stdout + proc.stderr
        assert (proc.returncode == 0) == success, (name, proc.stdout, proc.stderr)
        assert len(restarts.read_text().splitlines()) == count, name
        assert before == (digest(machine), digest(local))
        assert not (root / "unsafe").exists()
        print("PASS", name)

    test("check-only", args=("--check",))
    assert exe.read_bytes() == original
    test("precheck-fail", False)
    assert exe.read_bytes() == original
    test("restart-fail", False, 2)
    assert exe.read_bytes() == original
    test("no-ready", False, 2)
    assert exe.read_bytes() == original
    test("upgrade", count=1)
    assert digest(exe) == digest(bundle / "micloud-node")
    assert any(p.read_bytes() == original for p in root.glob("micloud-node-rs.previous.*"))
    test("same-binary")
    exe.write_bytes(original)
    test("stopped", state="inactive")
    assert digest(exe) == digest(bundle / "micloud-node")
    run.write_bytes(run.read_bytes()[:-1])
    test("damaged-archive", False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(sys.argv[1]).resolve(), Path(tmp))
