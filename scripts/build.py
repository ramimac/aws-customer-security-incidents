#!/usr/bin/env python3
"""Validate incident YAML files, regenerate README.md table, and export JSON/CSV."""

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


def load_traildiscover_index(root: Path) -> dict[str, dict[str, Any]]:
    td_path = root / "data" / "schema" / "traildiscover_events.json"
    if not td_path.exists():
        return {}
    payload = json.loads(td_path.read_text(encoding="utf-8"))
    return payload.get("events", {})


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
    td_events = load_traildiscover_index(root)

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

        if td_events:
            for api in data.get("cloudtrail_apis") or []:
                if isinstance(api, str) and api not in td_events:
                    errors.append(
                        f"{path.name}:cloudtrail_apis: '{api}' not found in data/schema/traildiscover_events.json"
                    )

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


def build_attack_navigator_layer(incidents: list[dict[str, Any]]) -> dict[str, Any]:
    tech_incidents: dict[str, list[str]] = defaultdict(list)
    for inc in incidents:
        label = f"{inc['name']} ({inc['date']})"
        for tech_id in inc.get("mitre_attack") or []:
            tech_incidents[tech_id].append(label)

    max_score = max((len(v) for v in tech_incidents.values()), default=1)
    techniques = [
        {
            "techniqueID": tech_id,
            "score": len(names),
            "comment": ", ".join(names),
            "enabled": True,
            "showSubtechniques": "." in tech_id,
        }
        for tech_id, names in sorted(tech_incidents.items())
    ]

    return {
        "name": "AWS Customer Security Incidents",
        "versions": {
            "attack": "16",
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": "MITRE ATT&CK techniques observed across publicly disclosed AWS customer security incidents.",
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
            {"label": "Observed in 1 incident", "color": "#ffe766"},
            {"label": f"Most observed ({max_score} incidents)", "color": "#d73a49"},
        ],
    }


def write_exports(out_dir: Path, incidents: list[dict[str, Any]], td_events: dict[str, dict[str, Any]] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    td_events = td_events or {}

    # JSON export (strip internal ordering tie-breaker)
    exported = []
    td_urls: dict[str, str] = {}
    for inc in incidents:
        item = {k: v for k, v in inc.items() if k != "order"}
        exported.append(item)
        for api in inc.get("cloudtrail_apis") or []:
            if api in td_events:
                td_id = td_events[api]["traildiscover_id"]
                td_urls[api] = f"https://traildiscover.cloud/#{quote(td_id, safe='-')}"

    json_payload = {
        "schema_version": "1.0",
        "count": len(exported),
        "traildiscover_urls": dict(sorted(td_urls.items())),
        "incidents": exported,
    }
    (out_dir / "incidents.json").write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # MITRE ATT&CK Navigator layer export
    layer = build_attack_navigator_layer(exported)
    (out_dir / "attack-navigator.json").write_text(
        json.dumps(layer, indent=2, ensure_ascii=False) + "\n",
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
    with (out_dir / "incidents.csv").open("w", encoding="utf-8", newline="") as f:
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


def build_site(root: Path, site_out: Path) -> list[str]:
    incidents, errors = load_and_validate_incidents(root)
    if errors:
        return errors

    site_src = root / "site"
    if not site_src.exists():
        return [f"Missing site source directory: {site_src}"]

    if site_out.exists():
        shutil.rmtree(site_out)
    shutil.copytree(site_src, site_out)
    write_exports(site_out / "data", incidents, load_traildiscover_index(root))
    return []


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
        write_exports(root / "dist", incidents, load_traildiscover_index(root))
    return []


def compute_stats(root: Path, incidents: list[dict[str, Any]]) -> dict[str, Any]:
    schema = json.loads((root / "data" / "schema" / "incident.schema.json").read_text(encoding="utf-8"))
    n = len(incidents)
    fields: dict[str, int] = {}
    for key in schema["properties"]:
        if key == "order":
            continue
        fields[key] = sum(1 for inc in incidents if key in inc and inc[key] not in (None, [], ""))

    summary_substance: dict[str, dict[str, int]] = {}
    for sub in ("root_cause", "escalation", "impact"):
        vals = [inc["summary"][sub].strip() for inc in incidents]
        na = sum(1 for v in vals if v.lower() == "n/a")
        unk = sum(1 for v in vals if v.lower().startswith("unknown"))
        summary_substance[sub] = {"substantive": n - na - unk, "na": na, "unknown": unk}

    sources = {
        "total_links": sum(len(inc["sources"]) for inc in incidents),
        "multi_source": sum(1 for inc in incidents if len(inc["sources"]) > 1),
        "with_tier": sum(1 for inc in incidents if any("tier" in s for s in inc["sources"])),
        "with_publisher": sum(1 for inc in incidents if any("publisher" in s for s in inc["sources"])),
        "with_archive_url": sum(1 for inc in incidents if any(s.get("archive_url") for s in inc["sources"])),
    }

    by_year = dict(sorted(Counter(inc["date"][:4] for inc in incidents).items()))
    return {
        "total": n,
        "fields": fields,
        "summary_substance": summary_substance,
        "sources": sources,
        "by_year": by_year,
    }


def format_stats(stats: dict[str, Any]) -> str:
    n = stats["total"]
    pct = (lambda c: (c / n * 100.0) if n else 0.0)
    lines = [f"Incident Coverage Metrics ({n} total)", "", "Schema Fields:"]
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
            f"  total_links          {src['total_links']} (avg {avg:.2f}/incident, {src['multi_source']} with 2+)",
            f"  sources[].tier       {src['with_tier']:3d}/{n} ({pct(src['with_tier']):5.1f}%)",
            f"  sources[].publisher  {src['with_publisher']:3d}/{n} ({pct(src['with_publisher']):5.1f}%)",
            f"  sources[].archive_url {src['with_archive_url']:2d}/{n} ({pct(src['with_archive_url']):5.1f}%)",
            "",
            "By Year:",
            "  " + ", ".join(f"{yr}: {cnt}" for yr, cnt in stats["by_year"].items()),
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build README.md table and dist/ exports from data/incidents/*.yaml.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    parser.add_argument("--check", action="store_true", help="Validate YAML and fail if README.md is out of sync")
    parser.add_argument("--no-dist", action="store_true", help="Skip generating dist/incidents.{json,csv}")
    parser.add_argument("--site-out", type=Path, default=None, help="Build static GitHub Pages bundle into this directory")
    parser.add_argument("--stats", action="store_true", help="Print per-field coverage metrics (does not rewrite files unless combined without --check)")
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
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(format_stats(compute_stats(args.root, incidents)))
        return 0

    errors = build(args.root, check=args.check, emit_dist=not args.no_dist)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.stats:
        incidents, _ = load_and_validate_incidents(args.root)
        print(format_stats(compute_stats(args.root, incidents)))
        print()

    mode = "check passed" if args.check else "build complete"
    print(f"OK: Incident YAML validation and {mode}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
