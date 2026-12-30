"""Unit tests for the static GitHub Pages bundle built by scripts/build.py."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402


class StaticSiteTests(unittest.TestCase):
    def test_build_site_produces_complete_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "_site"
            errors = build.build_site(ROOT, out_dir)
            self.assertEqual(errors, [], f"Unexpected build_site errors: {errors}")

            for rel in (
                "index.html",
                "app.js",
                "data/incidents.json",
                "data/incidents.csv",
                "data/attack-navigator.json",
            ):
                fpath = out_dir / rel
                self.assertTrue(fpath.exists(), f"Missing expected site artifact: {rel}")
                self.assertGreater(fpath.stat().st_size, 0, f"Empty site artifact: {rel}")

            html = (out_dir / "index.html").read_text(encoding="utf-8")
            self.assertIn('src="app.js"', html)
            self.assertIn('href="data/incidents.json"', html)
            self.assertIn('href="data/incidents.csv"', html)
            self.assertIn('href="data/attack-navigator.json"', html)

            payload = json.loads((out_dir / "data" / "incidents.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertGreaterEqual(payload["count"], 118)
            self.assertEqual(len(payload["incidents"]), payload["count"])
            self.assertIn("traildiscover_urls", payload)
            self.assertGreater(len(payload["traildiscover_urls"]), 0)

            nav = json.loads((out_dir / "data" / "attack-navigator.json").read_text(encoding="utf-8"))
            self.assertEqual(nav["domain"], "enterprise-attack")
            self.assertGreater(len(nav["techniques"]), 0)

            with (out_dir / "data" / "incidents.csv").open(encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), payload["count"])


if __name__ == "__main__":
    unittest.main()
