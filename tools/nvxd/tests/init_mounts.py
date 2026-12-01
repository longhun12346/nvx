"""Boot the product initramfs on WHP with a regular file in place of each pseudo mountpoint."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def check(openvmm, kernel, initrd, work, filesystem, target):
    # Linux unpacks later newc entries over the base archive, removing an empty directory
    # when the new entry changes its type. Leave the product /init and its tools intact.
    (work / target).touch()
    overlay = work / "mountpoint.cpio"
    subprocess.run(["tar.exe", "--format", "newc", "-cf", overlay, "-C", work, target], check=True)
    image = work / "boot.img"
    shutil.copyfile(initrd, image)
    with image.open("ab") as output:
        output.write(bytes(-output.tell() % 4))
        output.write(overlay.read_bytes())
    report = work / "outcome.json"
    result = subprocess.run([
        openvmm, "--machine", "microvm", "--single-process", "--processors", "1",
        "--hypervisor", "whp", "--cpu-profile", "host", "--memory", "128M",
        "--kernel", kernel, "--initrd", image, "--virtio-console", "console",
        "--guest-shutdown-action", "exit", "--microvm-report", report,
    ], input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    marker = f"NVX-INIT-ERROR: cannot mount {filesystem} on /{target}".encode()
    if result.returncode != 1 or marker not in result.stdout or b"NVX-GUEST-BOOT-OK" in result.stdout:
        raise RuntimeError(f"unexpected /{target} boot outcome: {result.returncode}, {result.stdout[-2000:]!r}")
    outcome = json.loads(report.read_bytes())["outcome"]
    if (outcome["operation"], outcome["category"], outcome["status_code"]) != ("run", "guest-exit", 1):
        raise RuntimeError(f"unexpected /{target} VMM report: {outcome}")


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--openvmm", "--kernel", "--initrd"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    for filesystem, target in (("proc", "proc"), ("sysfs", "sys")):
        with tempfile.TemporaryDirectory(prefix=f"nvx-init-{target}-") as temporary:
            check(args.openvmm, args.kernel, args.initrd, Path(temporary), filesystem, target)
        print(f"PASS /{target}: guest reported mount failure and exited with status 1")


if __name__ == "__main__":
    main()
