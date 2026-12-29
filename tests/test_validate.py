"""Unit tests for scripts/validate.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import validate  # noqa: E402


class ValidateRepoTests(unittest.TestCase):
    def test_current_repository_is_valid(self) -> None:
        errors = validate.validate_repo(ROOT)
        self.assertEqual(errors, [], f"Unexpected repo validation errors: {errors}")

    def _validate_tmp(self, filename: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / filename
            p.write_text(content, encoding="utf-8")
            return validate.validate_file(p)

    def test_detects_duplicate_row(self) -> None:
        md = (
            "| Date | Vulnerability | Reference |\n"
            "| --- | --- | --- |\n"
            "| 2026, January | Leak | [Post](https://example.com) |\n"
            "| 2026, January | Leak | [Post](https://example.com) |\n"
        )
        errs = self._validate_tmp("DISCLOSURE.md", md)
        self.assertTrue(any("Duplicate row" in e for e in errs), errs)

    def test_detects_chronological_out_of_order(self) -> None:
        md = (
            "| Name | Date | Root Cause | Escalation Vector(s) | Impact | Link to details |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| Acme | 2026, March | Key leak | N/A | Theft | [Ref](https://example.com/1) |\n"
            "| Beta | 2026, January | Key leak | N/A | Theft | [Ref](https://example.com/2) |\n"
        )
        errs = self._validate_tmp("README.md", md)
        self.assertTrue(any("Out of chronological order" in e for e in errs), errs)

    def test_detects_abbreviated_month(self) -> None:
        md = (
            "| Date | Leak | Reference |\n"
            "| --- | --- | --- |\n"
            "| 2026, Jan | 10 keys | [Ref](https://example.com) |\n"
        )
        errs = self._validate_tmp("KEYLEAKS.md", md)
        self.assertTrue(any("full month name" in e for e in errs), errs)

    def test_detects_alphabetical_order_in_actors(self) -> None:
        md = (
            "| Name | Vectors | Reports |\n"
            "| --- | --- | --- |\n"
            "| Zebra | Keys | [R1](https://example.com/1) |\n"
            "| Alpha | Keys | [R2](https://example.com/2) |\n"
        )
        errs = self._validate_tmp("ACTORS.md", md)
        self.assertTrue(any("Out of alphabetical order" in e for e in errs), errs)

    def test_detects_unescaped_pipe_and_trailing_char(self) -> None:
        md = (
            "| Date | Leak | Reference |\n"
            "| --- | --- | --- |\n"
            "| 2026, January | 10 keys | [Title | Subtitle](https://example.com) |\n"
            "| 2026, February | 20 keys | [Post](https://example.com/2) |©\n"
        )
        errs = self._validate_tmp("KEYLEAKS.md", md)
        self.assertTrue(any("Expected 3 columns" in e for e in errs), errs)
        self.assertTrue(any("must end with '|'" in e for e in errs), errs)

    def test_detects_malformed_url_and_link_whitespace(self) -> None:
        md = (
            "| Date | Vulnerability | Reference |\n"
            "| --- | --- | --- |\n"
            "| 2026, January | Key leak | [ Bad Title ](v) |\n"
        )
        errs = self._validate_tmp("DISCLOSURE.md", md)
        self.assertTrue(any("Malformed URL" in e for e in errs), errs)
        self.assertTrue(any("whitespace in link text" in e for e in errs), errs)

    def test_detects_empty_cell_eof_nbsp_dup_word(self) -> None:
        md = (
            "| Date | Vulnerability | Reference |\n"
            "| --- | --- | --- |\n"
            "| 2026, January |  | [Post\u00a0discloses discloses](https://example.com) |"
        )
        errs = self._validate_tmp("DISCLOSURE.md", md)
        self.assertTrue(any("Empty table cell" in e for e in errs), errs)
        self.assertTrue(any("Missing trailing newline" in e for e in errs), errs)
        self.assertTrue(any("non-breaking space" in e for e in errs), errs)
        self.assertTrue(any("Repeated word" in e for e in errs), errs)

    def test_detects_broken_bullets_and_unbalanced_quotes(self) -> None:
        ssrf = "* [Entry](https://example.com) |\n"
        self.assertTrue(any("Stray trailing pipe" in e for e in self._validate_tmp("SSRF.md", ssrf)))

        usages = "# Header\n\n\n\n\n\nMissing bullet item\n"
        self.assertTrue(any("must start with '* '" in e for e in self._validate_tmp("USAGES.md", usages)))

        reports = (
            "## Reports\n\n"
            "| Report | Takeaways |\n"
            "| --- | --- |\n"
            '| Org: [Rep](https://example.com) | "Unclosed quote |\n'
        )
        self.assertTrue(any("Unbalanced double quote" in e for e in self._validate_tmp("REPORTS.md", reports)))


if __name__ == "__main__":
    unittest.main()
