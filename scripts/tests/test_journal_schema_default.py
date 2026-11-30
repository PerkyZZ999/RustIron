"""W836: the bundle's default journal schema is the journal's own SCHEMA_VERSION."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class JournalSchemaDefault(unittest.TestCase):
    def test_bundle_default_matches_the_rust_schema_version(self):
        storage = (ROOT / "crates/journal/src/storage.rs").read_text(encoding="utf-8")
        rust = int(re.search(r"^const SCHEMA_VERSION: i64 = (\d+);", storage, re.M).group(1))
        source = (ROOT / "scripts/release/bundle_release.py").read_text(encoding="utf-8")
        defaults = [
            int(n)
            for n in re.findall(
                r"journal[_-]schema[_-]version\"?,? (?:type=int, )?default=(\d+)|journal_schema_version: int = (\d+)",
                source,
            )
            for n in n
            if n
        ]
        self.assertTrue(defaults)
        self.assertEqual(set(defaults), {rust})


if __name__ == "__main__":
    unittest.main()
