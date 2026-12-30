#!/usr/bin/env python3
"""Sync compact TrailDiscover CloudTrail event index into data/schema/traildiscover_events.json."""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from pathlib import Path
from typing import Any

TRAILDISCOVER_URL = "https://traildiscover.cloud/events.json"
TECH_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")


def extract_technique_ids(raw: dict[str, Any]) -> list[str]:
    ids: set[str] = set()
    for field in ("mitreAttackTechniques", "mitreAttackSubTechniques"):
        for item in raw.get(field) or []:
            m = TECH_ID_RE.search(str(item))
            if m:
                ids.add(m.group(1))
    return sorted(ids)


def build_index(raw_events: list[dict[str, Any]]) -> dict[str, Any]:
    events: dict[str, dict[str, Any]] = {}
    for raw in raw_events:
        event_source = str(raw.get("eventSource", "")).strip()
        event_name = str(raw.get("eventName", "")).strip()
        aws_service = str(raw.get("awsService", "")).strip()
        if not event_source or not event_name:
            continue
        service_prefix = event_source.removesuffix(".amazonaws.com").lower()
        key = f"{service_prefix}:{event_name}"
        events[key] = {
            "aws_service": aws_service,
            "traildiscover_id": f"{aws_service}-{event_name}",
            "mitre_attack": extract_technique_ids(raw),
            "used_in_wild": bool(raw.get("usedInWild", False)),
        }
    return {
        "source": TRAILDISCOVER_URL,
        "count": len(events),
        "events": dict(sorted(events.items())),
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Sync pinned TrailDiscover CloudTrail event catalog.")
    parser.add_argument("--from-file", type=Path, default=None, help="Read raw TrailDiscover events.json from local file")
    parser.add_argument(
        "--out",
        type=Path,
        default=root / "data" / "schema" / "traildiscover_events.json",
        help="Output path for pinned index",
    )
    args = parser.parse_args(argv)

    if args.from_file is not None:
        raw_events = json.loads(args.from_file.read_text(encoding="utf-8"))
    else:
        req = urllib.request.Request(TRAILDISCOVER_URL, headers={"User-Agent": "aws-customer-security-incidents/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_events = json.loads(resp.read().decode("utf-8"))

    index = build_index(raw_events)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"OK: Wrote {index['count']} TrailDiscover events to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
