#!/usr/bin/env python3
"""Validate incident and case-study YAML files, regenerate README.md and CASESTUDIES.md tables, and export JSON/CSV."""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import quote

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
CASESTUDIES_BEGIN_MARKER = "<!-- BEGIN:CASESTUDIES_TABLE -->"
CASESTUDIES_END_MARKER = "<!-- END:CASESTUDIES_TABLE -->"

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

CSV_FIELDS = [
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


def format_date(iso_date: str) -> str:
    if len(iso_date) == 4:
        return iso_date
    year, month = iso_date.split("-", 1)
    return f"{year}, {MONTH_NAMES[int(month)]}"


def date_sort_key(entry: dict[str, Any]) -> tuple[int, int, int, str]:
    iso_date = entry["date"]
    if len(iso_date) == 4:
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


def render_table(entries: list[dict[str, Any]], header: str) -> str:
    lines = [
        header,
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for entry in entries:
        name = escape_cell(entry["name"])
        date_str = format_date(entry["date"])
        root_cause = escape_cell(entry["summary"]["root_cause"])
        escalation = escape_cell(entry["summary"]["escalation"])
        impact = escape_cell(entry["summary"]["impact"])
        links = format_sources(entry["sources"])
        lines.append(f"| {name} | {date_str} | {root_cause} | {escalation} | {impact} | {links} |")
    return "\n".join(lines)


def render_incidents_table(incidents: list[dict[str, Any]]) -> str:
    return render_table(
        incidents,
        "| Name | Date | Root Cause | Escalation Vector(s) | Impact | Link to details |",
    )


def render_casestudies_table(casestudies: list[dict[str, Any]]) -> str:
    return render_table(
        casestudies,
        "| Report | Date | Root Cause | Escalation or Persistence Vector(s) | Impact | Link to details |",
    )


def load_traildiscover_index(root: Path) -> dict[str, dict[str, Any]]:
    td_path = root / "data" / "schema" / "traildiscover_events.json"
    if not td_path.exists():
        return {}
    payload = json.loads(td_path.read_text(encoding="utf-8"))
    return payload.get("events", {})


def load_and_validate_entries(
    root: Path,
    subdir: str = "incidents",
    label: str = "incident",
) -> tuple[list[dict[str, Any]], list[str]]:
    schema_path = root / "data" / "schema" / "incident.schema.json"
    entries_dir = root / "data" / subdir
    errors: list[str] = []

    if not schema_path.exists():
        return [], [f"Missing schema file: {schema_path}"]
    if not entries_dir.exists():
        return [], [f"Missing {label} directory: {entries_dir}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    td_events = load_traildiscover_index(root)

    yaml_files = sorted(entries_dir.glob("*.yaml"))
    if not yaml_files:
        return [], [f"No {label} YAML files found in {entries_dir}"]

    entries: list[dict[str, Any]] = []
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

        entry_id = data.get("id")
        if isinstance(entry_id, str):
            if entry_id != path.stem:
                errors.append(f"{path.name}: 'id' ({entry_id}) must match filename stem ({path.stem})")
            if entry_id in seen_ids:
                errors.append(f"{path.name}: Duplicate id '{entry_id}' (already in {seen_ids[entry_id].name})")
            else:
                seen_ids[entry_id] = path

        for idx, src in enumerate(data.get("sources") or []):
            if isinstance(src, dict) and isinstance(src.get("title"), str):
                if src["title"] != src["title"].strip():
                    errors.append(f"{path.name}:sources[{idx}].title: Leading/trailing whitespace")

        if td_events:
            for api in data.get("cloudtrail_apis") or []:
                if isinstance(api, str) and api not in td_events:
                    errors.append(
                        f"{path.name}:cloudtrail_apis: '{api}' not found in data/schema/traildiscover_events.json"
                    )

        mitre_list = [t for t in (data.get("mitre_attack") or []) if isinstance(t, str)]
        mitre_set = set(mitre_list)
        for tech in sorted(mitre_set):
            if "." in tech:
                parent = tech.split(".", 1)[0]
                if parent in mitre_set:
                    errors.append(
                        f"{path.name}:mitre_attack: Parent+child duplicate '{parent}' and '{tech}'; "
                        "keep only the specific sub-technique"
                    )

        if not file_errors:
            entries.append(data)

    entries.sort(key=date_sort_key)
    return entries, errors


def load_and_validate_incidents(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    return load_and_validate_entries(root, subdir="incidents", label="incident")


def load_and_validate_casestudies(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    return load_and_validate_entries(root, subdir="casestudies", label="case study")


def update_marked_section(
    doc_text: str,
    table_md: str,
    begin_marker: str,
    end_marker: str,
    doc_name: str,
) -> str:
    if begin_marker not in doc_text or end_marker not in doc_text:
        raise ValueError(f"{doc_name} must contain both {begin_marker} and {end_marker}")
    pre, rest = doc_text.split(begin_marker, 1)
    _, post = rest.split(end_marker, 1)
    return f"{pre}{begin_marker}\n{table_md}\n{end_marker}{post}"


def update_readme_content(readme_text: str, table_md: str) -> str:
    return update_marked_section(readme_text, table_md, BEGIN_MARKER, END_MARKER, "README.md")


def update_casestudies_content(casestudies_text: str, table_md: str) -> str:
    return update_marked_section(
        casestudies_text,
        table_md,
        CASESTUDIES_BEGIN_MARKER,
        CASESTUDIES_END_MARKER,
        "CASESTUDIES.md",
    )


def build_attack_navigator_layer(
    incidents: list[dict[str, Any]],
    casestudies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    tech_entries: dict[str, list[str]] = defaultdict(list)
    for inc in incidents:
        label = f"{inc['name']} ({inc['date']})"
        for tech_id in inc.get("mitre_attack") or []:
            tech_entries[tech_id].append(label)

    for cs in casestudies or []:
        label = f"[Case Study] {cs['name']} ({cs['date']})"
        for tech_id in cs.get("mitre_attack") or []:
            tech_entries[tech_id].append(label)

    max_score = max((len(v) for v in tech_entries.values()), default=1)
    techniques = [
        {
            "techniqueID": tech_id,
            "score": len(names),
            "comment": ", ".join(names),
            "enabled": True,
            "showSubtechniques": "." in tech_id,
        }
        for tech_id, names in sorted(tech_entries.items())
    ]

    description = (
        "MITRE ATT&CK techniques observed across publicly disclosed AWS customer security incidents "
        "and vendor-reported case studies."
        if casestudies
        else "MITRE ATT&CK techniques observed across publicly disclosed AWS customer security incidents."
    )

    return {
        "name": "AWS Customer Security Incidents",
        "versions": {
            "attack": "16",
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description,
        "filters": {
            "platforms": ["IaaS", "SaaS", "Identity Provider", "Containers", "Linux", "Windows", "macOS"],
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffe766", "#ff9900", "#d73a49"],
            "minValue": 0,
            "maxValue": max_score,
        },
        "legendItems": [
            {"label": "Observed in 1 entry", "color": "#ffe766"},
            {"label": f"Most observed ({max_score} entries)", "color": "#d73a49"},
        ],
    }


def _export_collection(
    out_dir: Path,
    basename: str,
    list_key: str,
    entries: list[dict[str, Any]],
    td_events: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    exported: list[dict[str, Any]] = []
    td_urls: dict[str, str] = {}
    for entry in entries:
        item = {k: v for k, v in entry.items() if k != "order"}
        exported.append(item)
        for api in entry.get("cloudtrail_apis") or []:
            if api in td_events:
                td_id = td_events[api]["traildiscover_id"]
                td_urls[api] = f"https://traildiscover.cloud/#{quote(td_id, safe='-')}"

    json_payload = {
        "schema_version": "1.0",
        "count": len(exported),
        "traildiscover_urls": dict(sorted(td_urls.items())),
        list_key: exported,
    }
    (out_dir / f"{basename}.json").write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    with (out_dir / f"{basename}.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for entry in exported:
            writer.writerow(
                {
                    "id": entry["id"],
                    "name": entry["name"],
                    "date": entry["date"],
                    "disclosed": entry.get("disclosed", ""),
                    "root_cause": entry["summary"]["root_cause"],
                    "escalation": entry["summary"]["escalation"],
                    "impact": entry["summary"]["impact"],
                    "initial_access": ";".join(entry.get("initial_access", [])),
                    "credential_type": ";".join(entry.get("credential_type", [])),
                    "impact_categories": ";".join(entry.get("impact_categories", [])),
                    "aws_services": ";".join(entry.get("aws_services", [])),
                    "cloudtrail_apis": ";".join(entry.get("cloudtrail_apis", [])),
                    "mitre_attack": ";".join(entry.get("mitre_attack", [])),
                    "cves": ";".join(entry.get("cves", [])),
                    "actors": ";".join(entry.get("actors", [])),
                    "clouds": ";".join(entry.get("clouds", ["aws"])),
                    "ai_assisted": "" if "ai_assisted" not in entry else str(entry["ai_assisted"]).lower(),
                    "source_urls": ";".join(s["url"] for s in entry["sources"]),
                }
            )

    return exported


def write_exports(
    out_dir: Path,
    incidents: list[dict[str, Any]],
    td_events: dict[str, dict[str, Any]] | None = None,
    casestudies: list[dict[str, Any]] | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    td_events = td_events or {}

    exported_incidents = _export_collection(out_dir, "incidents", "incidents", incidents, td_events)
    exported_casestudies = _export_collection(
        out_dir, "casestudies", "casestudies", casestudies or [], td_events
    )

    # Combined MITRE ATT&CK Navigator layer export
    layer = build_attack_navigator_layer(exported_incidents, exported_casestudies)
    (out_dir / "attack-navigator.json").write_text(
        json.dumps(layer, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _has_casestudies(root: Path) -> bool:
    return (root / "data" / "casestudies").exists() or (root / "CASESTUDIES.md").exists()


def build_site(root: Path, site_out: Path) -> list[str]:
    incidents, errors = load_and_validate_incidents(root)
    casestudies: list[dict[str, Any]] = []
    if _has_casestudies(root):
        casestudies, cs_errors = load_and_validate_casestudies(root)
        errors.extend(cs_errors)
    if errors:
        return errors

    site_src = root / "site"
    if not site_src.exists():
        return [f"Missing site source directory: {site_src}"]

    if site_out.exists():
        shutil.rmtree(site_out)
    shutil.copytree(site_src, site_out)
    write_exports(site_out / "data", incidents, load_traildiscover_index(root), casestudies)
    return []


def build(root: Path, *, check: bool = False, emit_dist: bool = True) -> list[str]:
    incidents, errors = load_and_validate_incidents(root)
    casestudies: list[dict[str, Any]] = []
    has_cs = _has_casestudies(root)
    if has_cs:
        casestudies, cs_errors = load_and_validate_casestudies(root)
        errors.extend(cs_errors)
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

    casestudies_path = root / "CASESTUDIES.md"
    current_casestudies: str | None = None
    expected_casestudies: str | None = None
    if has_cs:
        if not casestudies_path.exists():
            return [f"Missing CASESTUDIES.md at {casestudies_path}"]
        current_casestudies = casestudies_path.read_text(encoding="utf-8")
        cs_table_md = render_casestudies_table(casestudies)
        try:
            expected_casestudies = update_casestudies_content(current_casestudies, cs_table_md)
        except ValueError as exc:
            return [str(exc)]

    if check:
        drift_errors: list[str] = []
        if current_readme != expected_readme:
            drift_errors.append(
                "README.md is out of sync with data/incidents/*.yaml. "
                "Run 'python3 scripts/build.py' to regenerate."
            )
        if has_cs and current_casestudies != expected_casestudies:
            drift_errors.append(
                "CASESTUDIES.md is out of sync with data/casestudies/*.yaml. "
                "Run 'python3 scripts/build.py' to regenerate."
            )
        return drift_errors

    if current_readme != expected_readme:
        readme_path.write_text(expected_readme, encoding="utf-8")
    if has_cs and expected_casestudies is not None and current_casestudies != expected_casestudies:
        casestudies_path.write_text(expected_casestudies, encoding="utf-8")
    if emit_dist:
        write_exports(root / "dist", incidents, load_traildiscover_index(root), casestudies)
    return []


def compute_stats(root: Path, entries: list[dict[str, Any]]) -> dict[str, Any]:
    schema = json.loads((root / "data" / "schema" / "incident.schema.json").read_text(encoding="utf-8"))
    n = len(entries)
    fields: dict[str, int] = {}
    for key in schema["properties"]:
        if key == "order":
            continue
        fields[key] = sum(1 for entry in entries if key in entry and entry[key] not in (None, [], ""))

    summary_substance: dict[str, dict[str, int]] = {}
    for sub in ("root_cause", "escalation", "impact"):
        vals = [entry["summary"][sub].strip() for entry in entries]
        na = sum(1 for v in vals if v.lower() == "n/a")
        unk = sum(1 for v in vals if v.lower().startswith("unknown"))
        summary_substance[sub] = {"substantive": n - na - unk, "na": na, "unknown": unk}

    sources = {
        "total_links": sum(len(entry["sources"]) for entry in entries),
        "multi_source": sum(1 for entry in entries if len(entry["sources"]) > 1),
        "with_tier": sum(1 for entry in entries if any("tier" in s for s in entry["sources"])),
        "with_publisher": sum(1 for entry in entries if any("publisher" in s for s in entry["sources"])),
        "with_archive_url": sum(1 for entry in entries if any(s.get("archive_url") for s in entry["sources"])),
    }

    by_year = dict(sorted(Counter(entry["date"][:4] for entry in entries).items()))
    return {
        "total": n,
        "fields": fields,
        "summary_substance": summary_substance,
        "sources": sources,
        "by_year": by_year,
    }


def format_stats(
    stats: dict[str, Any],
    *,
    title: str = "Incident Coverage Metrics",
    unit: str = "incident",
) -> str:
    n = stats["total"]
    pct = (lambda c: (c / n * 100.0) if n else 0.0)
    lines = [f"{title} ({n} total)", "", "Schema Fields:"]
    for key, count in stats["fields"].items():
        lines.append(f"  {key:<20s} {count:3d}/{n} ({pct(count):5.1f}%)")

    lines.extend(["", "Core Summary Substance:"])
    for sub, counts in stats["summary_substance"].items():
        lines.append(
            f"  summary.{sub:<12s} substantive={counts['substantive']:3d} ({pct(counts['substantive']):5.1f}%), "
            f"N/A={counts['na']:2d}, Unknown={counts['unknown']:2d}"
        )

    src = stats["sources"]
    avg = (src["total_links"] / n) if n else 0.0
    lines.extend(
        [
            "",
            "Sources:",
            f"  total_links          {src['total_links']} (avg {avg:.2f}/{unit}, {src['multi_source']} with 2+)",
            f"  sources[].tier       {src['with_tier']:3d}/{n} ({pct(src['with_tier']):5.1f}%)",
            f"  sources[].publisher  {src['with_publisher']:3d}/{n} ({pct(src['with_publisher']):5.1f}%)",
            f"  sources[].archive_url {src['with_archive_url']:2d}/{n} ({pct(src['with_archive_url']):5.1f}%)",
            "",
            "By Year:",
            "  " + ", ".join(f"{yr}: {cnt}" for yr, cnt in stats["by_year"].items()),
        ]
    )
    return "\n".join(lines)


def _print_all_stats(root: Path, incidents: list[dict[str, Any]], casestudies: list[dict[str, Any]]) -> None:
    print(format_stats(compute_stats(root, incidents), title="Customer Incident Coverage Metrics", unit="incident"))
    if casestudies:
        print()
        print(
            format_stats(
                compute_stats(root, casestudies),
                title="Vendor Case Study Coverage Metrics",
                unit="case study",
            )
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build README.md / CASESTUDIES.md tables and dist/ exports from data/{incidents,casestudies}/*.yaml."
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    parser.add_argument(
        "--check", action="store_true", help="Validate YAML and fail if README.md or CASESTUDIES.md is out of sync"
    )
    parser.add_argument("--no-dist", action="store_true", help="Skip generating dist/ JSON/CSV exports")
    parser.add_argument("--site-out", type=Path, default=None, help="Build static GitHub Pages bundle into this directory")
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Print per-field coverage metrics (does not rewrite files unless combined without --check)",
    )
    args = parser.parse_args(argv)

    if args.site_out is not None:
        errors = build_site(args.root, args.site_out)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"OK: Built static site bundle in {args.site_out}.")
        return 0

    if args.stats and not args.check:
        incidents, errors = load_and_validate_incidents(args.root)
        casestudies: list[dict[str, Any]] = []
        if _has_casestudies(args.root):
            casestudies, cs_errors = load_and_validate_casestudies(args.root)
            errors.extend(cs_errors)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        _print_all_stats(args.root, incidents, casestudies)
        return 0

    errors = build(args.root, check=args.check, emit_dist=not args.no_dist)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.stats:
        incidents, _ = load_and_validate_incidents(args.root)
        casestudies = load_and_validate_casestudies(args.root)[0] if _has_casestudies(args.root) else []
        _print_all_stats(args.root, incidents, casestudies)
        print()

    mode = "check passed" if args.check else "build complete"
    print(f"OK: Incident and case study YAML validation and {mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
