#!/usr/bin/env python3
"""Validate incident YAML files, regenerate README.md table, and export JSON/CSV."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
    from jsonschema import Draft202012Validator
except ImportError as exc:
    print(
        f"ERROR: Missing dependency ({exc.name}). Install dev dependencies with:\n"
        "  pip install -r requirements-dev.txt",
        file=sys.stderr,
    )
    raise SystemExit(2)

BEGIN_MARKER = "<!-- BEGIN:INCIDENTS_TABLE -->"
END_MARKER = "<!-- END:INCIDENTS_TABLE -->"

MONTH_NAMES = {
    1: "January",
    2: "February",
    3: "March",
    4: "April",
    5: "May",
    6: "June",
    7: "July",
    8: "August",
    9: "September",
    10: "October",
    11: "November",
    12: "December",
}

UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")


def format_date(iso_date: str) -> str:
    if iso_date.endswith("-unknown"):
        return f"{iso_date[:4]}, Unknown"
    if len(iso_date) == 4:
        return iso_date
    year, month = iso_date.split("-", 1)
    return f"{year}, {MONTH_NAMES[int(month)]}"


def date_sort_key(entry: dict[str, Any]) -> tuple[int, int, int, str]:
    iso_date = entry["date"]
    if iso_date.endswith("-unknown"):
        year, month = int(iso_date[:4]), 13
    elif len(iso_date) == 4:
        year, month = int(iso_date), 0
    else:
        y, m = iso_date.split("-", 1)
        year, month = int(y), int(m)
    order = entry.get("order", 9999)
    return (year, month, order, entry["id"])


def escape_cell(text: str) -> str:
    return UNESCAPED_PIPE_RE.sub(r"\\|", text.strip())


def format_sources(sources: list[dict[str, Any]]) -> str:
    parts = []
    for src in sources:
        title = escape_cell(src["title"])
        url = src["url"].strip()
        parts.append(f"[{title}]({url})")
    return ", ".join(parts)


def render_incidents_table(incidents: list[dict[str, Any]]) -> str:
    lines = [
        "| Name | Date | Root Cause | Escalation Vector(s) | Impact | Link to details |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for inc in incidents:
        name = escape_cell(inc["name"])
        date_str = format_date(inc["date"])
        root_cause = escape_cell(inc["summary"]["root_cause"])
        escalation = escape_cell(inc["summary"]["escalation"])
        impact = escape_cell(inc["summary"]["impact"])
        links = format_sources(inc["sources"])
        lines.append(f"| {name} | {date_str} | {root_cause} | {escalation} | {impact} | {links} |")
    return "\n".join(lines)


def load_and_validate_incidents(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    schema_path = root / "data" / "schema" / "incident.schema.json"
    incidents_dir = root / "data" / "incidents"
    errors: list[str] = []

    if not schema_path.exists():
        return [], [f"Missing schema file: {schema_path}"]
    if not incidents_dir.exists():
        return [], [f"Missing incidents directory: {incidents_dir}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    yaml_files = sorted(incidents_dir.glob("*.yaml"))
    if not yaml_files:
        return [], [f"No incident YAML files found in {incidents_dir}"]

    incidents: list[dict[str, Any]] = []
    seen_ids: dict[str, Path] = {}

    for path in yaml_files:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: YAML parse error: {exc}")
            continue

        if not isinstance(data, dict):
            errors.append(f"{path.name}: Top-level YAML value must be a mapping")
            continue

        file_errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
        for err in file_errors:
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(f"{path.name}:{loc}: {err.message}")

        inc_id = data.get("id")
        if isinstance(inc_id, str):
            if inc_id != path.stem:
                errors.append(f"{path.name}: 'id' ({inc_id}) must match filename stem ({path.stem})")
            if inc_id in seen_ids:
                errors.append(f"{path.name}: Duplicate id '{inc_id}' (already in {seen_ids[inc_id].name})")
            else:
                seen_ids[inc_id] = path

        for idx, src in enumerate(data.get("sources") or []):
            if isinstance(src, dict) and isinstance(src.get("title"), str):
                if src["title"] != src["title"].strip():
                    errors.append(f"{path.name}:sources[{idx}].title: Leading/trailing whitespace")

        if not file_errors:
            incidents.append(data)

    incidents.sort(key=date_sort_key)
    return incidents, errors


def update_readme_content(readme_text: str, table_md: str) -> str:
    if BEGIN_MARKER not in readme_text or END_MARKER not in readme_text:
        raise ValueError(f"README.md must contain both {BEGIN_MARKER} and {END_MARKER}")
    pre, rest = readme_text.split(BEGIN_MARKER, 1)
    _, post = rest.split(END_MARKER, 1)
    return f"{pre}{BEGIN_MARKER}\n{table_md}\n{END_MARKER}{post}"


def write_exports(root: Path, incidents: list[dict[str, Any]]) -> None:
    dist_dir = root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)

    # JSON export (strip internal ordering tie-breaker)
    exported = []
    for inc in incidents:
        item = {k: v for k, v in inc.items() if k != "order"}
        exported.append(item)

    json_payload = {
        "schema_version": "1.0",
        "count": len(exported),
        "incidents": exported,
    }
    (dist_dir / "incidents.json").write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # CSV export
    csv_fields = [
        "id",
        "name",
        "date",
        "disclosed",
        "root_cause",
        "escalation",
        "impact",
        "initial_access",
        "credential_type",
        "impact_categories",
        "aws_services",
        "cloudtrail_apis",
        "mitre_attack",
        "cves",
        "actors",
        "clouds",
        "ai_assisted",
        "source_urls",
    ]
    with (dist_dir / "incidents.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for inc in exported:
            writer.writerow(
                {
                    "id": inc["id"],
                    "name": inc["name"],
                    "date": inc["date"],
                    "disclosed": inc.get("disclosed", ""),
                    "root_cause": inc["summary"]["root_cause"],
                    "escalation": inc["summary"]["escalation"],
                    "impact": inc["summary"]["impact"],
                    "initial_access": ";".join(inc.get("initial_access", [])),
                    "credential_type": ";".join(inc.get("credential_type", [])),
                    "impact_categories": ";".join(inc.get("impact_categories", [])),
                    "aws_services": ";".join(inc.get("aws_services", [])),
                    "cloudtrail_apis": ";".join(inc.get("cloudtrail_apis", [])),
                    "mitre_attack": ";".join(inc.get("mitre_attack", [])),
                    "cves": ";".join(inc.get("cves", [])),
                    "actors": ";".join(inc.get("actors", [])),
                    "clouds": ";".join(inc.get("clouds", ["aws"])),
                    "ai_assisted": "" if "ai_assisted" not in inc else str(inc["ai_assisted"]).lower(),
                    "source_urls": ";".join(s["url"] for s in inc["sources"]),
                }
            )


def build(root: Path, *, check: bool = False, emit_dist: bool = True) -> list[str]:
    incidents, errors = load_and_validate_incidents(root)
    if errors:
        return errors

    readme_path = root / "README.md"
    if not readme_path.exists():
        return [f"Missing README.md at {readme_path}"]

    current_readme = readme_path.read_text(encoding="utf-8")
    table_md = render_incidents_table(incidents)
    try:
        expected_readme = update_readme_content(current_readme, table_md)
    except ValueError as exc:
        return [str(exc)]

    if check:
        if current_readme != expected_readme:
            return [
                "README.md is out of sync with data/incidents/*.yaml. "
                "Run 'python3 scripts/build.py' to regenerate."
            ]
        return []

    readme_path.write_text(expected_readme, encoding="utf-8")
    if emit_dist:
        write_exports(root, incidents)
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build README.md table and dist/ exports from data/incidents/*.yaml.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    parser.add_argument("--check", action="store_true", help="Validate YAML and fail if README.md is out of sync")
    parser.add_argument("--no-dist", action="store_true", help="Skip generating dist/incidents.{json,csv}")
    args = parser.parse_args(argv)

    errors = build(args.root, check=args.check, emit_dist=not args.no_dist)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    mode = "check passed" if args.check else "build complete"
    print(f"OK: Incident YAML validation and {mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
