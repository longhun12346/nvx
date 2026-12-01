"""Publication contract tests (standard library only)."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from release_metadata import generate


class ReleaseMetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.binaries = self.repo / "bin"
        self.guest = self.repo / "guest"
        self.revision = "a" * 40
        self.openvmm = "b" * 40
        for directory, name, assets in [
            (self.binaries, "BUILD-INFO.txt", ["nvxd.exe", "openvmm.exe", "whp-legacy-cpuid-probe.exe"]),
            (self.guest, "GUEST-INFO.txt", [
                "vmlinux", "vmlinux.config", "vmlinux.provenance.json", "initramfs.cpio.gz",
                "initramfs.cpio.gz.packages.json", "ubuntu-distro.erofs",
                "ubuntu-distro.erofs.manifest.json", "nvxd-guest"]),
        ]:
            directory.mkdir()
            info = f"nvx_revision={self.revision}\nopenvmm_revision={self.openvmm}\n"
            (directory / name).write_text(info)
            digest = hashlib.sha256(b"artifact").hexdigest()
            for asset in assets:
                (directory / asset).write_bytes(b"artifact")
            (directory / "SHA256SUMS").write_text("".join(f"{digest}  {asset}\n" for asset in assets))
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            (self.binaries / name).write_text("notice")

    def git(self, args):
        if "ls-tree" in args:
            return f"160000 commit {self.openvmm}\topenvmm\n".encode()
        if "rev-parse" in args:
            return ("c" * 40 + "\n").encode()
        return {
            self.revision + ":VERSION": b"0.1.0\n",
            self.revision + ":tools/nvxd/Cargo.toml": b'[package]\nversion = "0.2.0"\n',
            self.revision + ":ubuntu/packages.lock.json": b"{}\n",
        }[args[-1]]

    def generate(self):
        with patch("release_metadata.subprocess.check_output", side_effect=self.git):
            return generate(self.repo, self.revision, self.binaries, self.guest)

    def test_records_versions_source_trees_and_all_artifact_files(self):
        metadata = self.generate()
        self.assertEqual(metadata["nvxdVersion"], "0.2.0")
        self.assertEqual(metadata["sources"]["openvmm"]["revision"], self.openvmm)
        self.assertIn("bin/BUILD-INFO.txt", metadata["files"])
        self.assertIn("guest/GUEST-INFO.txt", metadata["files"])
        self.assertNotIn(str(self.repo), json.dumps(metadata))
        self.assertEqual(metadata, self.generate())

    def test_rejects_artifact_corruption(self):
        (self.guest / "nvxd-guest").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.generate()

    def test_rejects_mixed_revisions(self):
        (self.binaries / "BUILD-INFO.txt").write_text("nvx_revision=" + "d" * 40)
        with self.assertRaisesRegex(ValueError, "revision mismatch"):
            self.generate()

    def test_accepts_fully_listed_ci_artifacts(self):
        for path in (self.binaries, self.guest):
            entries = [f"{hashlib.sha256(p.read_bytes()).hexdigest()} *{p.name}\n"
                       for p in path.iterdir() if p.name != "SHA256SUMS"]
            (path / "SHA256SUMS").write_text("".join(entries))
        self.assertIn("guest/nvxd-guest", self.generate()["files"])

    def test_refuses_a_missing_payload_and_an_unlisted_payload(self):
        path = self.guest / "nvxd-guest"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "Missing artifact files"):
            self.generate()
        path.write_bytes(b"artifact")
        (self.guest / "unlisted").touch()
        with self.assertRaisesRegex(ValueError, "Unlisted artifact"):
            self.generate()

    def test_rejects_malformed_and_duplicate_sum_paths(self):
        sums = self.guest / "SHA256SUMS"
        text = sums.read_text()
        digest = "a" * 64
        for extra in [f"{digest}  ../vmlinux", f"{digest}  C:\\vmlinux", f"{digest.upper()}  foo",
                      text.splitlines()[0]]:
            with self.subTest(extra=extra):
                sums.write_text(text + extra + "\n")
                with self.assertRaisesRegex(ValueError, "Malformed|repeated"):
                    self.generate()

    def test_rejects_symlink_manifest(self):
        path = self.guest / "SHA256SUMS"
        saved = self.repo / "guest-sums"
        path.rename(saved)
        try:
            path.symlink_to(saved)
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaisesRegex(ValueError, "plain artifact file"):
            self.generate()


if __name__ == "__main__":
    unittest.main()
