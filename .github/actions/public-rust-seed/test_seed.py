import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import seed


class SeedTests(unittest.TestCase):
    def test_reject_non_registry_and_changed_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            for source, checksum in [(seed.REGISTRY, "different"), ("git+https://invalid", "expected")]:
                lock.write_text(f'[[package]]\nname="public-fixture"\n[[package]]\nname="item"\nversion="1"\nsource="{source}"\nchecksum="{checksum}"\n')
                with self.assertRaises(ValueError):
                    seed.validate(lock, {"item": ["1", "expected"]})

    def test_only_canonical_objects_with_same_compiler(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "seed.zip"
            stamp = {"compiler": "pinned"}
            for name in ("../bad", "a/b/" + "c" * 64, "a/a/" + "a" * 64):
                with zipfile.ZipFile(archive, "w") as z:
                    z.writestr("identity.json", json.dumps(stamp))
                    z.writestr(name, b"test")
                with self.assertRaises(ValueError):
                    seed.unpack(archive, root / "out", {})
                if name.startswith("a/a/"):
                    self.assertEqual(seed.unpack(archive, root / "out", stamp), 1)
                else:
                    with self.assertRaises(ValueError):
                        seed.unpack(archive, root / "out", stamp)
            self.assertFalse((root / "bad").exists())
