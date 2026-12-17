"""Release verification regression tests, with no server or system changes."""

import json
from pathlib import Path
import platform
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from verify_release import FILES, MANIFEST, digest, manifest, stage, verify


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "source"
        self.path.mkdir()
        for name in FILES:
            (self.path / name).write_text(name)
        self.info = self.path / "build-info.json"
        self.info.write_text(json.dumps({"architecture": platform.machine(), "glibc": [2, 34]}))
        self.expected = self.seal()

    def seal(self):
        sums = self.path / MANIFEST
        sums.write_bytes(manifest(self.path))
        return digest(sums)

    def test_stage_is_private_and_never_replaces_files(self):
        dest = self.root / "stage"
        stage(self.path, self.expected, dest)
        verify(dest, self.expected)
        self.assertEqual(dest.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            stage(self.path, self.expected, dest)
        verify(dest, self.expected)

    def test_tampering_and_manifest_replacement(self):
        dest = self.root / "stage"
        (self.path / "hpqld").write_bytes(b"modified")
        for _ in range(2):
            with self.assertRaises(ValueError):
                stage(self.path, self.expected, dest)
            self.assertFalse(dest.exists())
            self.seal()

    def test_extra_missing_or_linked_files(self):
        extra = self.path / "master.key"
        extra.touch()
        with self.assertRaises(ValueError):
            verify(self.path, self.expected)
        extra.unlink()
        helper = self.path / "gitea-access.sh"
        other = self.root / "other"
        helper.rename(other)
        with self.assertRaises(ValueError):
            verify(self.path, self.expected)
        helper.symlink_to(other)
        with self.assertRaises(ValueError):
            verify(self.path, self.expected)

    def test_incompatible_platform(self):
        for arch, version in (("other", [2, 34]), (platform.machine(), [99, 0])):
            self.info.write_text(json.dumps({"architecture": arch, "glibc": version}))
            with self.assertRaises(ValueError):
                verify(self.path, self.seal())


if __name__ == "__main__":
    unittest.main()
