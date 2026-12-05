"""Windows share creators retain ownership without weakening authorization."""

import argparse
import json
import subprocess
import tempfile
import time
from pathlib import Path

from p8_support import BoundedSidecar, stop_sidecar
from runtime_assets import artifact_args


CREATE = """
import json, os, pathlib
root = pathlib.Path.cwd()
uid, gid = os.getuid(), os.getgid()
assert uid != 0, (uid, gid)
file = root / 'guest-file'
file.write_text('created')
assert (file.stat().st_uid, file.stat().st_gid) == (uid, gid), file.stat()
os.chmod(file, 0o644)
directory = root / 'guest-directory'
directory.mkdir()
assert (directory.stat().st_uid, directory.stat().st_gid) == (uid, gid), directory.stat()
(directory / 'nested').write_text('nested')
host = root / 'host-file'
assert (host.stat().st_uid, host.stat().st_gid) == (0, 0), host.stat()
refused = False
try:
    os.chmod(host, 0o644)
except PermissionError:
    refused = True
assert refused, 'guest chmod of a host-created file was not refused'
print(json.dumps({'uid': uid, 'gid': gid}))
"""

REOPEN = """
import json, os, pathlib, sys
root = pathlib.Path.cwd()
file = root / 'guest-file'
expected = (int(sys.argv[1]), int(sys.argv[2]))
with file.open('a') as stream:
    stream.write('-reopened')
assert (file.stat().st_uid, file.stat().st_gid) == expected, file.stat()
assert (root / 'host-file').stat().st_uid == 0
refused = False
try:
    os.chmod(file, 0o644)
except PermissionError:
    refused = True
assert refused == (os.getuid() != expected[0]), (os.getuid(), expected, refused)
own = root / 'peer-file'
own.write_text('peer')
assert (own.stat().st_uid, own.stat().st_gid) == (os.getuid(), os.getgid()), own.stat()
os.chmod(own, 0o644)
print(json.dumps({'uid': os.getuid(), 'gid': os.getgid()}))
"""

READ_ONLY = """
import errno, os, pathlib
root = pathlib.Path.cwd()
assert (root / 'guest-file').read_text() == 'created-reopened'
for operation in (lambda: (root / 'forbidden').write_text('bad'),
                  lambda: os.chmod(root / 'guest-file', 0o644)):
    refused = False
    try:
        operation()
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.EPERM, errno.EROFS), error
        refused = True
    assert refused, 'read-only authorization permitted mutation'
"""


def check_mode(args, isolated):
    mode = "isolated" if isolated else "shared"
    with tempfile.TemporaryDirectory(prefix="nvxd-share-owner-") as temporary:
        root = Path(temporary)
        data = root / "data"
        data.mkdir()
        (data / "host-file").write_text("host")
        workspaces = {name: root / name for name in ("a", "b")}
        for workspace in workspaces.values():
            workspace.mkdir()
        command = [
            str(args.nvxd), *artifact_args(args.repo, args.initrd),
            "--hypervisor", "whp", "--cpu-profile", "host",
            "--state-dir", str(root / "state"), "--capability-cache", "none",
            *(["--session-isolation"] if isolated else []),
        ]
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        failed = False
        try:
            client = BoundedSidecar(process)
            deadline = time.monotonic() + 180
            request_id = 0

            def call(op, **fields):
                nonlocal request_id
                request_id += 1
                return client.ok(dict(id=request_id, op=op, **fields), deadline)

            def execute(session, key, script, *extra, access="rw"):
                call(
                    "exec", session=session, execId=key,
                    argv=["python3", "-c", script, *extra], cwd=str(data),
                    timeoutMs=90000,
                    mounts=[dict(mountId="data", hostPath=str(data), mode=access)],
                )
                client.succeeded([key], deadline)
                return client.stdout_of(key)

            opened = {
                name: call(
                    "session.open", session=name,
                    workspace=str(workspace), memoryMiB=1024,
                )
                for name, workspace in workspaces.items()
            }
            if opened["a"]["runtimeId"] != opened["b"]["runtimeId"]:
                raise RuntimeError("peer sessions did not share one VM")
            creator = json.loads(execute("a", "create", CREATE))
            print(f"CASE share_owner.{mode}.create_chmod PASS", flush=True)
            peer = json.loads(execute(
                "b", "reopen", REOPEN, str(creator["uid"]), str(creator["gid"]),
            ))
            if isolated and creator["uid"] == peer["uid"]:
                raise RuntimeError("isolated sessions share a workload UID")
            print(f"CASE share_owner.{mode}.reopen_preserves_owner PASS", flush=True)
            execute("a", "read-only", READ_ONLY, access="ro")
            if (data / "forbidden").exists():
                raise RuntimeError("read-only request created a host entry")
            print(
                f"CASE share_owner.{mode}.read_only_refuses_mutation PASS", flush=True,
            )
            call("session.close", session="a")
            execute("b", "survivor", "print('survived')\n", access="ro")
            diagnostics = call("diagnostics")
            if not diagnostics["vm"] or \
                    diagnostics["vm"]["runtimeId"] != opened["b"]["runtimeId"]:
                raise RuntimeError("closing the creator retired the peer VM")
            print(f"CASE share_owner.{mode}.peer_survives_revoke PASS", flush=True)
            call("session.close", session="b")
            clean = call("diagnostics")
            if clean["vm"] or clean["sessionCount"] or clean["cleanupPending"]:
                raise RuntimeError(f"share-owner regression leaked state: {clean}")
            print(f"CASE share_owner.{mode}.clean_teardown PASS", flush=True)
        except BaseException:
            failed = True
            raise
        finally:
            try:
                stop_sidecar(process)
            except Exception:
                if not failed:
                    raise


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--nvxd", "--repo", "--initrd"):
        parser.add_argument(flag, type=Path, required=True)
    parser.add_argument(
        "--mode", choices=("shared", "isolated", "both"), default="both",
    )
    args = parser.parse_args()
    for isolated in (False, True):
        if args.mode == "both" or args.mode == ("isolated" if isolated else "shared"):
            check_mode(args, isolated)


if __name__ == "__main__":
    main()
