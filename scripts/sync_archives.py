#!/usr/bin/env python3
"""Backfill verified Wayback Machine archive_url snapshots for incident and case-study YAML files."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:
    print(
        f"ERROR: Missing dependency ({exc.name}). Install dev dependencies with:\n"
        "  pip install -r requirements-dev.txt",
        file=sys.stderr,
    )
    raise SystemExit(2)

ARCHIVE_HOSTS = ("web.archive.org", "archive.ph", "archive.today", "archive.is", "archive.md")
UA = "aws-customer-security-incidents-archiver/1.0 (https://github.com/ramimac/aws-customer-security-incidents)"

KEY_ORDER = [
    "id",
    "name",
    "date",
    "disclosed",
    "order",
    "clouds",
    "ai_assisted",
    "summary",
    "initial_access",
    "credential_type",
    "impact_categories",
    "aws_services",
    "cloudtrail_apis",
    "mitre_attack",
    "cves",
    "actors",
    "sources",
]

SOURCE_KEY_ORDER = ("title", "url", "tier", "publisher", "archive_url")
WAYBACK_URL_RE = re.compile(r"^https?://web\.archive\.org/web/\d+/https?://\S+$")


class RateLimitedError(Exception):
    """Raised when Wayback Machine responds with HTTP 429 after retries."""


def is_already_archive(url: str) -> bool:
    host = urllib.parse.urlparse(url.strip()).netloc.lower()
    return any(host == h or host.endswith("." + h) for h in ARCHIVE_HOSTS)


def normalize_wayback_url(url: str) -> str:
    return url.replace("http://web.archive.org/", "https://web.archive.org/", 1).strip()


def ordered_dict(d: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in KEY_ORDER:
        if k in d and d[k] is not None:
            out[k] = d[k]
    for k, v in d.items():
        if k not in out and v is not None:
            out[k] = v
    return out


def ordered_source(src: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in SOURCE_KEY_ORDER:
        if k in src and src[k] is not None:
            out[k] = src[k]
    for k, v in src.items():
        if k not in out and v is not None:
            out[k] = v
    return out


def lookup_wayback_available(url: str, *, timeout: int = 15, retries: int = 2) -> str | None:
    """Query archive.org/wayback/available for an existing HTTP-200 snapshot."""
    params = urllib.parse.urlencode({"url": url})
    api_url = f"https://archive.org/wayback/available?{params}"
    for attempt in range(retries + 1):
        req = urllib.request.Request(api_url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                closest = (data.get("archived_snapshots") or {}).get("closest") or {}
                if closest.get("available") and str(closest.get("status", "")) == "200" and closest.get("url"):
                    arch = normalize_wayback_url(str(closest["url"]))
                    if WAYBACK_URL_RE.match(arch):
                        return arch
                return None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                if attempt < retries:
                    time.sleep(20 * (attempt + 1))
                    continue
                raise RateLimitedError("Wayback availability API returned HTTP 429") from exc
            if exc.code in (500, 502, 503, 504) and attempt < retries:
                time.sleep(3 * (attempt + 1))
                continue
            return None
        except Exception:
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            return None
    return None


def save_page_now(url: str, *, timeout: int = 25) -> str | None:
    """Submit a URL to Wayback Save Page Now and return a verified snapshot URL if captured."""
    save_url = f"https://web.archive.org/save/{url}"
    req = urllib.request.Request(save_url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content_loc = resp.headers.get("Content-Location") or ""
            if content_loc.startswith("/web/"):
                arch = normalize_wayback_url(f"https://web.archive.org{content_loc}")
                if WAYBACK_URL_RE.match(arch):
                    return arch
            final_url = normalize_wayback_url(resp.geturl())
            if WAYBACK_URL_RE.match(final_url):
                return final_url
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RateLimitedError("Wayback Save Page Now returned HTTP 429") from exc
        return None
    except Exception:
        return None
    return None


def discover_yaml_files(root: Path, explicit_files: list[Path] | None = None) -> list[Path]:
    if explicit_files:
        out: list[Path] = []
        for f in explicit_files:
            resolved = f if f.is_absolute() else (root / f)
            if resolved.exists() and resolved.suffix == ".yaml":
                out.append(resolved)
        return sorted(set(out), reverse=True)

    files: list[Path] = []
    for subdir in ("incidents", "casestudies"):
        d = root / "data" / subdir
        if d.exists():
            files.extend(d.glob("*.yaml"))
    # Sort newest-first so recent additions are prioritized ahead of older unarchivable URLs
    return sorted(files, key=lambda p: p.name, reverse=True)


def sync_files(
    yaml_files: list[Path],
    *,
    save: bool = False,
    delay: float = 1.2,
    max_urls: int = 40,
    dry_run: bool = False,
    lookup_fn=lookup_wayback_available,
    save_fn=save_page_now,
) -> dict[str, int]:
    stats = {
        "files_scanned": len(yaml_files),
        "urls_queried": 0,
        "snapshots_found": 0,
        "snapshots_saved": 0,
        "files_updated": 0,
        "sources_updated": 0,
        "rate_limited": 0,
    }

    url_cache: dict[str, str | None] = {}
    stop_early = False

    for path in yaml_files:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue

        file_changed = False
        new_sources: list[dict[str, Any]] = []

        for src in data.get("sources") or []:
            s = dict(src)
            url = str(s.get("url", "")).strip()
            if url and not s.get("archive_url") and not is_already_archive(url):
                if url in url_cache:
                    arch = url_cache[url]
                elif stop_early or stats["urls_queried"] >= max_urls:
                    arch = None
                else:
                    stats["urls_queried"] += 1
                    try:
                        arch = lookup_fn(url)
                        if arch:
                            stats["snapshots_found"] += 1
                        elif save:
                            if delay > 0:
                                time.sleep(delay)
                            arch = save_fn(url)
                            if arch:
                                stats["snapshots_saved"] += 1
                    except RateLimitedError:
                        stats["rate_limited"] = 1
                        stop_early = True
                        arch = None
                    url_cache[url] = arch
                    if delay > 0 and not stop_early:
                        time.sleep(delay)

                if arch:
                    s["archive_url"] = arch
                    file_changed = True
                    stats["sources_updated"] += 1

            new_sources.append(ordered_source(s))

        if file_changed:
            stats["files_updated"] += 1
            if not dry_run:
                data["sources"] = new_sources
                rendered = yaml.safe_dump(ordered_dict(data), sort_keys=False, allow_unicode=True, width=1000)
                path.write_text(rendered, encoding="utf-8")

    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Backfill verified Wayback Machine archive_url snapshots in incident/case-study YAMLs."
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    parser.add_argument("--files", nargs="*", type=Path, default=None, help="Specific YAML files to process")
    parser.add_argument("--save", action="store_true", help="Submit unarchived URLs to Wayback Save Page Now")
    parser.add_argument("--delay", type=float, default=1.2, help="Polite delay in seconds between Wayback calls")
    parser.add_argument("--max-urls", type=int, default=40, help="Maximum unique URLs to query per run")
    parser.add_argument("--dry-run", action="store_true", help="Report findings without modifying files")
    args = parser.parse_args(argv)

    yaml_files = discover_yaml_files(args.root, args.files)
    stats = sync_files(
        yaml_files,
        save=args.save,
        delay=args.delay,
        max_urls=args.max_urls,
        dry_run=args.dry_run,
    )
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
