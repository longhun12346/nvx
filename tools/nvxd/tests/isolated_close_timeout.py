"""A stalled VMM outlives close's deadline; cleanup must converge without retiring its peer."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import time

from p8_support import BoundedSidecar, stop_sidecar, vmm_processes
from runtime_assets import artifact_args


def check(args, scenario):
    with tempfile.TemporaryDirectory(prefix="nvxd-close-timeout-") as directory:
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir()
        data = root / "data"
        data.mkdir()
        (data / "marker").write_text("authorized")
        process = subprocess.Popen([
            str(args.nvxd), *artifact_args(args.repo, args.initrd),
            "--cpu-profile", "host", "--session-isolation", "--max-running", "2",
            "--capability-cache", "none", "--state-dir", str(root / "state"),
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        handles = []
        suspended = False
        resumer = None
        try:
            sidecar = BoundedSidecar(process)
            deadline = time.monotonic() + 150
            request = 0

            def call(op, **fields):
                nonlocal request
                request += 1
                return sidecar.ok(dict(id=request, op=op, **fields), deadline)

            def ready(key):
                while not (workspace / (key + ".ready")).exists():
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"missing workload barrier: {key}")
                    call("diagnostics")
                    time.sleep(0.02)

            opened = call("session.open", session="a", workspace=str(workspace), memoryMiB=1024)
            names = ("a", "b") if scenario == "peer" else ("a",)
            if scenario == "peer":
                call("session.open", session="b", workspace=str(workspace), memoryMiB=1024)
            for name in names:
                call("exec", session=name, execId=name, argv=["sh", "-ec",
                     "test \"$(cat /workspace/mounts/data/marker)\" = authorized; "
                     f"echo ready >/workspace/{name}.ready; "
                     f"while [ ! -f /workspace/{name}.release ]; do sleep 0.05; done; echo survived"],
                     mounts=[dict(mountId="data", hostPath=str(data), mode="ro")])
                ready(name)
            handles = vmm_processes(process.pid)
            assert len(handles) == 1, handles
            handles[0].suspend()
            suspended = True
            request += 1
            reply = sidecar.request(dict(id=request, op="session.close", session="a"), deadline)
            assert not reply["ok"] and reply["reasonCode"] == "E_SESSION_CLOSE_FAILED", reply
            repeated = call("session.close", session="a")
            assert repeated["alreadyClosed"] and repeated["cleanupPending"], repeated
            pending = call("diagnostics")
            assert pending["cleanupPending"] == 1 and pending["closingGuestSessions"] == 1, pending
            if scenario == "shutdown":
                # Disconnect while the old VM is still stalled and its namespace is pending.
                stop_sidecar(process)
                handles[0].wait()
                suspended = False
                print(f"CASE p8.lifecycle.isolated_close_timeout_{scenario} PASS", flush=True)
                return
            if scenario == "peer":
                # Reopen the same name before maintenance can destroy its old namespace. The
                # request owns the lifecycle lock while a timer resumes the test-owned VMM.
                # Only the main thread reads or writes the sidecar protocol.
                resumer = threading.Timer(0.5, handles[0].resume)
                resumer.start()
                reopened = call("session.open", session="a", workspace=str(workspace), memoryMiB=1024)
                resumer.join()
                suspended = False
                assert reopened["runtimeId"] == opened["runtimeId"], reopened
                call("exec", session="a", execId="replacement-a", argv=["sh", "-ec",
                     "echo ready >/workspace/replacement-a.ready; "
                     "while [ ! -f /workspace/replacement-a.release ]; do sleep 0.05; done; "
                     "test \"$(cat /workspace/mounts/data/marker)\" = authorized; echo survived"],
                     mounts=[dict(mountId="data", hostPath=str(data), mode="ro")])
                ready("replacement-a")
            else:
                handles[0].resume()
                suspended = False
            terminal = sidecar.await_exits(["a"], deadline)["a"]
            assert terminal["outcome"] == "cancelled", terminal
            while True:
                clean = call("diagnostics")
                if not clean["cleanupPending"] and not clean["closingGuestSessions"]:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"deferred cleanup did not converge: {clean}")
                time.sleep(0.05)
            if scenario == "peer":
                assert clean["vm"]["runtimeId"] == opened["runtimeId"], clean
                assert all(name in clean["running"] for name in ("b", "replacement-a")), clean
                (workspace / "replacement-a.release").write_text("go")
                sidecar.succeeded(["replacement-a"], deadline)
                call("session.close", session="a")
                # Enough reopen/close churn to detect a leaked guest-side session slot.
                for _ in range(66):
                    call("session.open", session="a", workspace=str(workspace), memoryMiB=1024)
                    call("session.close", session="a")
                (workspace / "b.release").write_text("go")
                sidecar.succeeded(["b"], deadline)
                assert sidecar.stdout_of("b").strip() == b"survived"
                call("session.close", session="b")
            handles[0].wait()
            final = call("diagnostics")
            assert not any(final[key] for key in ("vm", "sessionCount", "cleanupPending", "closingGuestSessions")), final
            print(json.dumps({"close": reply, "pending": pending, "clean": clean, "final": final}))
            print(f"CASE p8.lifecycle.isolated_close_timeout_{scenario} PASS", flush=True)
        finally:
            if resumer is not None:
                resumer.join()
            if suspended:
                handles[0].resume()
            stop_sidecar(process)
            for handle in handles:
                handle.close()


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--nvxd", "--repo", "--initrd"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    for scenario in ("peer", "last", "shutdown"):
        check(args, scenario)


if __name__ == "__main__":
    main()
