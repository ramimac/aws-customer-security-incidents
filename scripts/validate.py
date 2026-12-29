#!/usr/bin/env python3
"""Validate markdown catalog files for syntax, duplicates, ordering, and hygiene."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MONTH_MAP = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

FULL_MONTHS = {
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
}

CATALOG_FILES = [
    "README.md",
    "CASESTUDIES.md",
    "ACTORS.md",
    "KEYLEAKS.md",
    "SSRF.md",
    "DISCLOSURE.md",
    "REPORTS.md",
    "USAGES.md",
]

OPTIONAL_CATALOG_FILES: list[str] = []

CHRONO_DATE_COL = {
    "README.md": 1,
    "CASESTUDIES.md": 1,
    "KEYLEAKS.md": 0,
    "DISCLOSURE.md": 0,
}

LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
DUP_WORD_RE = re.compile(r"\b([a-zA-Z]{2,})\s+\1\b", re.IGNORECASE)
SEP_CELL_RE = re.compile(r"^:?-{2,}:?$")


def split_md_row(line: str) -> list[str]:
    return re.split(r"(?<!\\)\|", line)


def parse_date(value: str) -> tuple[int, int | None, str | None] | None:
    s = value.strip()
    m = re.match(r"^(\d{4}),\s*([A-Za-z]+)$", s)
    if m:
        year = int(m.group(1))
        month_name = m.group(2)
        if month_name.lower() == "unknown":
            return (year, None, None)
        month = MONTH_MAP.get(month_name.lower())
        return (year, month, month_name)
    m = re.match(r"^(\d{4})$", s)
    if m:
        return (int(m.group(1)), 0, None)
    return None


def validate_file(path: Path) -> list[str]:
    errors: list[str] = []
    fname = path.name
    raw = path.read_text(encoding="utf-8")

    if raw and not raw.endswith("\n"):
        errors.append(f"{fname}:EOF: Missing trailing newline")

    lines = raw.splitlines()

    for idx, line in enumerate(lines, 1):
        # Link checks
        for m in LINK_RE.finditer(line):
            text, url = m.group(1), m.group(2)
            url_s = url.strip()
            if not re.match(r"^(https?://|#|[A-Za-z0-9_./-]+\.md(?:#[A-Za-z0-9_-]+)?$)", url_s):
                errors.append(f"{fname}:L{idx}: Malformed URL in link [{text}]({url})")
            if " " in url_s:
                errors.append(f"{fname}:L{idx}: Space in URL ({url})")
            if text != text.strip():
                errors.append(f"{fname}:L{idx}: Leading/trailing whitespace in link text '[{text}]'")

        if "\u00a0" in line:
            errors.append(f"{fname}:L{idx}: Contains non-breaking space (U+00A0)")

        for dm in DUP_WORD_RE.finditer(line):
            errors.append(f"{fname}:L{idx}: Repeated word '{dm.group(0)}'")

        if fname == "SSRF.md" and line.startswith("*") and line.rstrip().endswith("|"):
            errors.append(f"{fname}:L{idx}: Stray trailing pipe on bullet")

        if fname == "USAGES.md" and idx > 6 and line.strip() and not line.startswith("#"):
            if not line.startswith("* "):
                errors.append(f"{fname}:L{idx}: Entry must start with '* '")
            elif line.startswith("*  "):
                errors.append(f"{fname}:L{idx}: Extra space after bullet '*'")

        if fname == "REPORTS.md" and line.strip().startswith("|") and idx > 4:
            if line.count('"') % 2 != 0:
                errors.append(f"{fname}:L{idx}: Unbalanced double quote in row")

    # Table checks
    in_table = False
    header_cols = 0
    prev_date: tuple[int, int] | None = None
    prev_date_line = 0
    prev_name: str | None = None
    prev_name_line = 0
    seen_rows: dict[tuple[str, ...], int] = {}

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("|"):
            if not stripped.endswith("|"):
                errors.append(f"{fname}:L{idx}: Table row must end with '|' (got {stripped[-15:]!r})")
            parts = split_md_row(stripped)
            cols = [c.strip() for c in parts[1:-1]] if stripped.endswith("|") else [c.strip() for c in parts[1:]]

            if not in_table:
                in_table = True
                header_cols = len(cols)
                prev_date = None
                prev_date_line = 0
                prev_name = None
                prev_name_line = 0
                seen_rows = {}
                continue

            if cols and all(SEP_CELL_RE.match(c) for c in cols):
                if len(cols) != header_cols:
                    errors.append(f"{fname}:L{idx}: Separator column count {len(cols)} != header {header_cols}")
                continue

            if len(cols) != header_cols:
                errors.append(
                    f"{fname}:L{idx}: Expected {header_cols} columns, got {len(cols)} (check for unescaped '|')"
                )

            for ci, cell in enumerate(cols, 1):
                if cell == "":
                    errors.append(f"{fname}:L{idx}: Empty table cell in column {ci}")

            norm = tuple(c.lower() for c in cols)
            if norm in seen_rows:
                errors.append(f"{fname}:L{idx}: Duplicate row (matches L{seen_rows[norm]})")
            else:
                seen_rows[norm] = idx

            if fname in CHRONO_DATE_COL and len(cols) > CHRONO_DATE_COL[fname]:
                dstr = cols[CHRONO_DATE_COL[fname]]
                parsed = parse_date(dstr)
                if parsed is None:
                    errors.append(f"{fname}:L{idx}: Unrecognized date format '{dstr}'")
                else:
                    year, month, month_name = parsed
                    if month_name is not None and month_name.lower() not in FULL_MONTHS:
                        errors.append(f"{fname}:L{idx}: Use full month name in '{dstr}'")
                    if month is not None:
                        cur = (year, month)
                        if prev_date is not None and cur < prev_date:
                            errors.append(
                                f"{fname}:L{idx}: Out of chronological order ('{dstr}' precedes L{prev_date_line})"
                            )
                        prev_date = cur
                        prev_date_line = idx
            elif fname == "ACTORS.md" and cols:
                name = cols[0]
                if prev_name is not None and name.lower() < prev_name.lower():
                    errors.append(
                        f"{fname}:L{idx}: Out of alphabetical order ('{name}' precedes '{prev_name}' at L{prev_name_line})"
                    )
                prev_name = name
                prev_name_line = idx
        else:
            in_table = False

    return errors


def validate_repo(root: Path) -> list[str]:
    all_errors: list[str] = []
    for fname in CATALOG_FILES:
        fpath = root / fname
        if not fpath.exists():
            all_errors.append(f"{fname}: Missing expected catalog file")
            continue
        all_errors.extend(validate_file(fpath))
    for fname in OPTIONAL_CATALOG_FILES:
        fpath = root / fname
        if fpath.exists():
            all_errors.extend(validate_file(fpath))
    return all_errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate AWS customer security incident markdown catalogs.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    args = parser.parse_args(argv)

    errors = validate_repo(args.root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nValidation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print("OK: All catalog markdown files passed validation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
