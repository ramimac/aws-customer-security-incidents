"""Unit tests for scripts/build.py and data/schema/incident.schema.json."""

from __future__ import annotations

import csv
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402


class BuildIncidentsTests(unittest.TestCase):
    def test_current_repository_check_passes(self) -> None:
        errors = build.build(ROOT, check=True)
        self.assertEqual(errors, [], f"Unexpected build --check errors: {errors}")

    def test_idempotent_build_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(ROOT / "data", tmp_root / "data")
            shutil.copy2(ROOT / "README.md", tmp_root / "README.md")

            errs1 = build.build(tmp_root, check=False, emit_dist=True)
            self.assertEqual(errs1, [])
            readme_after_1 = (tmp_root / "README.md").read_text(encoding="utf-8")
            json_after_1 = (tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8")

            errs2 = build.build(tmp_root, check=False, emit_dist=True)
            self.assertEqual(errs2, [])
            self.assertEqual(readme_after_1, (tmp_root / "README.md").read_text(encoding="utf-8"))
            self.assertEqual(json_after_1, (tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8"))

            payload = json.loads(json_after_1)
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertEqual(payload["count"], len(payload["incidents"]))
            self.assertGreaterEqual(payload["count"], 118)
            self.assertTrue(all("order" not in inc for inc in payload["incidents"]))

            with (tmp_root / "dist" / "incidents.csv").open(encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), payload["count"])
            self.assertIn("cloudtrail_apis", rows[0])

    def _make_mini_repo(self, tmp: str, yaml_files: dict[str, str], readme: str | None = None) -> Path:
        root = Path(tmp)
        (root / "data" / "schema").mkdir(parents=True)
        (root / "data" / "incidents").mkdir(parents=True)
        shutil.copy2(
            ROOT / "data" / "schema" / "incident.schema.json",
            root / "data" / "schema" / "incident.schema.json",
        )
        shutil.copy2(
            ROOT / "data" / "schema" / "traildiscover_events.json",
            root / "data" / "schema" / "traildiscover_events.json",
        )
        for fname, content in yaml_files.items():
            (root / "data" / "incidents" / fname).write_text(content, encoding="utf-8")
        if readme is None:
            readme = (
                "# Catalog\n\n"
                f"{build.BEGIN_MARKER}\n"
                "placeholder\n"
                f"{build.END_MARKER}\n"
            )
        (root / "README.md").write_text(readme, encoding="utf-8")
        return root

    def test_check_detects_readme_drift(self) -> None:
        valid_yaml = (
            "id: 2026-01-acme\n"
            "name: Acme Corp\n"
            "date: '2026-01'\n"
            "summary:\n"
            "  root_cause: Leaked IAM key\n"
            "  escalation: N/A\n"
            "  impact: S3 bucket accessed\n"
            "sources:\n"
            "  - title: Acme Notice\n"
            "    url: https://example.com/acme\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(tmp, {"2026-01-acme.yaml": valid_yaml})
            # Out of sync before build
            errs = build.build(root, check=True)
            self.assertTrue(any("out of sync" in e for e in errs), errs)

            # In sync after build
            self.assertEqual(build.build(root, check=False, emit_dist=False), [])
            self.assertEqual(build.build(root, check=True), [])

    def test_enriched_incident_validates_and_exports(self) -> None:
        enriched = (
            "id: 2026-10-example\n"
            "name: Example Co\n"
            "date: '2026-10'\n"
            "disclosed: '2026-11-01'\n"
            "clouds: [aws, gcp]\n"
            "ai_assisted: true\n"
            "summary:\n"
            "  root_cause: Unpatched RCE (CVE-2026-12345)\n"
            "  escalation: Queried IMDS and Secrets Manager\n"
            "  impact: Bedrock LLMJacking\n"
            "initial_access: [vulnerability_exploit]\n"
            "credential_type: [imds_role]\n"
            "impact_categories: [llmjacking]\n"
            "aws_services: [ec2, secrets-manager, bedrock]\n"
            "cloudtrail_apis: [secretsmanager:GetSecretValue, bedrock:InvokeModel]\n"
            "mitre_attack: [T1190, T1552.005]\n"
            "cves: [CVE-2026-12345]\n"
            "actors: [teampcp]\n"
            "sources:\n"
            "  - title: Example Disclosure | Update\n"
            "    url: https://example.com/disclosure\n"
            "    tier: 1\n"
            "    publisher: Example Co\n"
            "    archive_url: null\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(tmp, {"2026-10-example.yaml": enriched})
            self.assertEqual(build.build(root, check=False, emit_dist=True), [])
            readme = (root / "README.md").read_text(encoding="utf-8")
            self.assertIn(r"Example Disclosure \| Update", readme)
            self.assertIn("| Example Co | 2026, October |", readme)

            payload = json.loads((root / "dist" / "incidents.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["incidents"][0]["cloudtrail_apis"], ["secretsmanager:GetSecretValue", "bedrock:InvokeModel"])

    def test_negative_schema_and_filename_checks(self) -> None:
        bad_yaml = (
            "id: 2026-01-wrong-stem\n"
            "name: Bad Co\n"
            "date: '2026-13'\n"
            "summary:\n"
            "  root_cause: Unknown\n"
            "  escalation: N/A\n"
            "  impact: Unknown\n"
            "initial_access: [not_a_real_enum]\n"
            "cloudtrail_apis: [not_an_api]\n"
            "mitre_attack: [INVALID]\n"
            "sources:\n"
            "  - title: Broken\n"
            "    url: ftp://bad-scheme\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(tmp, {"2026-01-actual.yaml": bad_yaml})
            errs = build.build(root, check=True)
            joined = "\n".join(errs)
            self.assertIn("must match filename stem", joined)
            self.assertIn("date", joined)
            self.assertIn("initial_access", joined)
            self.assertIn("cloudtrail_apis", joined)
            self.assertIn("mitre_attack", joined)
            self.assertIn("url", joined)

    def test_stats_report(self) -> None:
        incidents, errors = build.load_and_validate_incidents(ROOT)
        self.assertEqual(errors, [])
        stats = build.compute_stats(ROOT, incidents)
        self.assertEqual(stats["total"], len(incidents))
        self.assertEqual(stats["fields"]["id"], len(incidents))
        self.assertIn("2026", stats["by_year"])
        rendered = build.format_stats(stats)
        self.assertIn("Schema Fields:", rendered)
        self.assertIn("initial_access", rendered)
        self.assertIn("cloudtrail_apis", rendered)

    def test_rejects_unknown_traildiscover_api(self) -> None:
        bad_api_yaml = (
            "id: 2026-01-typo-api\n"
            "name: Typo Co\n"
            "date: '2026-01'\n"
            "summary:\n"
            "  root_cause: Key leak\n"
            "  escalation: N/A\n"
            "  impact: Exposure\n"
            "cloudtrail_apis: [iam:DefinitelyNotARealApi]\n"
            "sources:\n"
            "  - title: Notice\n"
            "    url: https://example.com/notice\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(tmp, {"2026-01-typo-api.yaml": bad_api_yaml})
            errs = build.build(root, check=True)
            self.assertTrue(any("not found in data/schema/traildiscover_events.json" in e for e in errs), errs)

    def test_attack_navigator_and_traildiscover_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(ROOT / "data", tmp_root / "data")
            shutil.copy2(ROOT / "README.md", tmp_root / "README.md")
            self.assertEqual(build.build(tmp_root, check=False, emit_dist=True), [])

            nav = json.loads((tmp_root / "dist" / "attack-navigator.json").read_text(encoding="utf-8"))
            self.assertEqual(nav["domain"], "enterprise-attack")
            self.assertEqual(nav["versions"]["layer"], "4.5")
            self.assertGreater(len(nav["techniques"]), 10)
            self.assertTrue(all(t["score"] >= 1 and t["comment"] for t in nav["techniques"]))

            inc_json = json.loads((tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8"))
            td_urls = inc_json["traildiscover_urls"]
            self.assertIn("secretsmanager:GetSecretValue", td_urls)
            self.assertTrue(td_urls["secretsmanager:GetSecretValue"].startswith("https://traildiscover.cloud/#"))


if __name__ == "__main__":
    unittest.main()
