"""Capture trusted boot state, then open a workspace and execute as the product user on WHP."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

from p8_support import BoundedSidecar, stop_sidecar
from runtime_assets import artifact_args


def restore(command, snapshot, workspace, isolated):
    flags = ["--session-isolation"] if isolated else []
    process = subprocess.Popen(
        [*command, "--snapshot", str(snapshot), *flags],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        sidecar = BoundedSidecar(process)
        deadline = time.monotonic() + 90
        sidecar.ok({"id": 1, "op": "session.open", "session": "restore",
                    "workspace": str(workspace), "memoryMiB": 1024}, deadline)
        sidecar.ok({"id": 2, "op": "exec", "session": "restore", "execId": "identity",
                    "argv": ["id", "-u"]}, deadline)
        sidecar.succeeded(["identity"], deadline)
        uid = sidecar.stdout_of("identity").strip()
        # The isolated keeper gives the first session its own UID.
        assert uid == (b"100000" if isolated else b"65534"), uid
        sidecar.ok({"id": 3, "op": "session.close", "session": "restore"}, deadline)
    finally:
        stop_sidecar(process)


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--nvxd", "--repo", "--initrd"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nvxd-snapshot-") as directory:
        base = Path(directory)
        command = [str(args.nvxd), *artifact_args(args.repo, args.initrd), "--cpu-profile",
                   "host", "--state-dir", str(base / "state"), "--capability-cache", "none"]
        snapshot = base / "snapshot"
        capture = subprocess.run([*command, "--capture", str(snapshot)], capture_output=True,
                                 text=True, timeout=120)
        assert capture.returncode == 0, capture.stderr
        assert json.loads(capture.stdout)["snapshot"] == "published"
        assert {path.name for path in snapshot.iterdir()} == {"key.bin", "snapshot.json", "openvmm"}
        workspace = base / "workspace"
        workspace.mkdir()
        for isolated in (False, True):
            restore(command, snapshot, workspace, isolated)


if __name__ == "__main__":
    main()
