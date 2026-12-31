"""Unit tests for scripts/sync_archives.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml

from scripts import sync_archives


SAMPLE_YAML = """id: 2026-01-example
name: Example Corp
date: '2026-01'
clouds:
- aws
summary:
  root_cause: Compromised key
  escalation: N/A
  impact: Data accessed
sources:
- title: Official Advisory
  url: https://example.com/advisory
  tier: 1
  publisher: Example Corp
- title: Archived Press
  url: https://web.archive.org/web/20260102000000/https://news.example.com/story
  tier: 3
  publisher: News
- title: Brand New Blog
  url: https://blog.example.com/new-post
  tier: 2
  publisher: SecBlog
"""


class SyncArchivesTests(unittest.TestCase):
    def test_is_already_archive(self) -> None:
        self.assertTrue(sync_archives.is_already_archive("https://web.archive.org/web/20250101/https://a.com"))
        self.assertTrue(sync_archives.is_already_archive("https://archive.ph/abc"))
        self.assertTrue(sync_archives.is_already_archive("http://archive.today/xyz"))
        self.assertFalse(sync_archives.is_already_archive("https://example.com/post"))

    def test_sync_files_populates_lookup_and_save_and_skips_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "2026-01-example.yaml"
            p.write_text(SAMPLE_YAML, encoding="utf-8")

            lookups: list[str] = []
            saves: list[str] = []

            def fake_lookup(url: str) -> str | None:
                lookups.append(url)
                if url == "https://example.com/advisory":
                    return "https://web.archive.org/web/20260105000000/https://example.com/advisory"
                return None

            def fake_save(url: str) -> str | None:
                saves.append(url)
                if url == "https://blog.example.com/new-post":
                    return "https://web.archive.org/web/20260106000000/https://blog.example.com/new-post"
                return None

            stats = sync_archives.sync_files(
                [p],
                save=True,
                delay=0,
                max_urls=10,
                lookup_fn=fake_lookup,
                save_fn=fake_save,
            )

            self.assertEqual(stats["urls_queried"], 2)
            self.assertEqual(stats["snapshots_found"], 1)
            self.assertEqual(stats["snapshots_saved"], 1)
            self.assertEqual(stats["files_updated"], 1)
            self.assertEqual(stats["sources_updated"], 2)
            self.assertEqual(lookups, ["https://example.com/advisory", "https://blog.example.com/new-post"])
            self.assertEqual(saves, ["https://blog.example.com/new-post"])

            updated = yaml.safe_load(p.read_text(encoding="utf-8"))
            self.assertEqual(
                updated["sources"][0]["archive_url"],
                "https://web.archive.org/web/20260105000000/https://example.com/advisory",
            )
            self.assertNotIn("archive_url", updated["sources"][1])
            self.assertEqual(
                updated["sources"][2]["archive_url"],
                "https://web.archive.org/web/20260106000000/https://blog.example.com/new-post",
            )

    def test_sync_files_handles_rate_limit_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "2026-01-example.yaml"
            p.write_text(SAMPLE_YAML, encoding="utf-8")

            calls = 0

            def fake_lookup(url: str) -> str | None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    return "https://web.archive.org/web/20260105000000/https://example.com/advisory"
                raise sync_archives.RateLimitedError("429")

            stats = sync_archives.sync_files([p], save=False, delay=0, max_urls=10, lookup_fn=fake_lookup)
            self.assertEqual(stats["rate_limited"], 1)
            self.assertEqual(stats["sources_updated"], 1)
            updated = yaml.safe_load(p.read_text(encoding="utf-8"))
            self.assertIn("archive_url", updated["sources"][0])
            self.assertNotIn("archive_url", updated["sources"][2])


if __name__ == "__main__":
    unittest.main()
