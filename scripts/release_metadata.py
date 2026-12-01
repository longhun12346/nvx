"""Create release metadata at publication time; consumers need no Git checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

from nvx_tools.common import sha256_file


def _is_link(metadata):
    return (stat.S_ISLNK(metadata.st_mode)
            or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _artifact_hashes(root, required, historically_unlisted):
    """Validate the flat CI archive inventory before using any name in SHA256SUMS."""
    if ".." in root.parts:
        raise ValueError(f"Invalid artifact directory: {root}")
    root = root.absolute()
    for parent in (*reversed(root.parents), root):
        metadata = parent.lstat()
        if _is_link(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"Expected plain artifact directory: {parent}")

    entries = {}
    for entry in sorted(root.iterdir()):
        metadata = entry.lstat()
        if _is_link(metadata) or not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"Expected plain artifact file: {entry}")
        entries[entry.name] = entry
    missing = required.union({"SHA256SUMS"}) - entries.keys()
    if missing:
        raise ValueError(f"Missing artifact files: {sorted(missing)}")
    sums = entries.pop("SHA256SUMS")
    listed = {}
    for line in sums.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if not match:
            raise ValueError(f"Malformed checksum line in {sums}")
        digest, name = match.groups()
        if name not in entries or name in listed:
            raise ValueError(f"Unexpected or repeated checksum name: {name}")
        listed[name] = digest
    unlisted = entries.keys() - listed.keys() - historically_unlisted
    if unlisted:
        raise ValueError(f"Unlisted artifact files: {sorted(unlisted)}")
    actual = {name: sha256_file(path) for name, path in entries.items()}
    for name, digest in listed.items():
        if actual[name] != digest:
            raise ValueError(f"Artifact checksum mismatch: {name}")
    return actual


def generate(repo, revision, binaries, guest):
    def git(*args, directory=repo):
        return subprocess.check_output(["git", "-C", str(directory), *args])

    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full commit hash")
    openvmm = git("ls-tree", revision, "openvmm").decode().split()[2]
    sources = {}
    for name, directory, sha in [("nvx", repo, revision), ("openvmm", repo / "openvmm", openvmm)]:
        sources[name] = {"revision": sha, "treeDigest": git("rev-parse", sha + "^{tree}", directory=directory).decode().strip()}
    files = {}
    for group, root, required, legacy in [
        ("bin", binaries, {"nvxd.exe", "openvmm.exe", "whp-legacy-cpuid-probe.exe",
                           "LICENSE", "THIRD_PARTY_NOTICES.md", "BUILD-INFO.txt"},
         {"LICENSE", "THIRD_PARTY_NOTICES.md", "BUILD-INFO.txt"}),
        ("guest", guest, {"vmlinux", "vmlinux.config", "vmlinux.provenance.json",
                          "initramfs.cpio.gz", "initramfs.cpio.gz.packages.json", "nvxd-guest",
                          "ubuntu-distro.erofs", "ubuntu-distro.erofs.manifest.json", "GUEST-INFO.txt"},
         {"GUEST-INFO.txt"}),
    ]:
        inventory = _artifact_hashes(root, required, legacy)
        files.update({f"{group}/{name}": digest for name, digest in inventory.items()})
    for root, name in [(binaries, "BUILD-INFO.txt"), (guest, "GUEST-INFO.txt")]:
        info = dict(line.split("=", 1) for line in (root / name).read_text().splitlines() if "=" in line)
        if info.get("nvx_revision") != revision or (root == binaries and info.get("openvmm_revision") != openvmm):
            raise ValueError("Artifact revision mismatch")
    cargo = git("show", revision + ":tools/nvxd/Cargo.toml").decode()
    return {
        "schemaVersion": 1,
        "version": git("show", revision + ":VERSION").decode().strip(),
        "nvxdVersion": re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M).group(1),
        "sources": sources,
        "ubuntuPackagesLockSha256": hashlib.sha256(git("show", revision + ":ubuntu/packages.lock.json")).hexdigest(),
        "files": files,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--revision", required=True)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--guest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    metadata = generate(args.repo, args.revision, args.binaries, args.guest)
    args.output.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(metadata, indent=2) + "\n").encode()
    (args.output / "nvx-release-metadata.json").write_bytes(data)
    (args.output / "nvx-release-metadata.sha256").write_text(
        hashlib.sha256(data).hexdigest() + "  nvx-release-metadata.json\n", encoding="utf-8")
