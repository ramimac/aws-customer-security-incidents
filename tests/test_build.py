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
            shutil.copy2(ROOT / "CASESTUDIES.md", tmp_root / "CASESTUDIES.md")

            errs1 = build.build(tmp_root, check=False, emit_dist=True)
            self.assertEqual(errs1, [])
            readme_after_1 = (tmp_root / "README.md").read_text(encoding="utf-8")
            cs_md_after_1 = (tmp_root / "CASESTUDIES.md").read_text(encoding="utf-8")
            json_after_1 = (tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8")
            cs_json_after_1 = (tmp_root / "dist" / "casestudies.json").read_text(encoding="utf-8")

            errs2 = build.build(tmp_root, check=False, emit_dist=True)
            self.assertEqual(errs2, [])
            self.assertEqual(readme_after_1, (tmp_root / "README.md").read_text(encoding="utf-8"))
            self.assertEqual(cs_md_after_1, (tmp_root / "CASESTUDIES.md").read_text(encoding="utf-8"))
            self.assertEqual(json_after_1, (tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8"))
            self.assertEqual(cs_json_after_1, (tmp_root / "dist" / "casestudies.json").read_text(encoding="utf-8"))

            payload = json.loads(json_after_1)
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertEqual(payload["count"], len(payload["incidents"]))
            self.assertGreaterEqual(payload["count"], 143)
            self.assertTrue(all("order" not in inc for inc in payload["incidents"]))

            with (tmp_root / "dist" / "incidents.csv").open(encoding="utf-8") as f:
                inc_rows = list(csv.DictReader(f))
            self.assertEqual(len(inc_rows), payload["count"])
            self.assertIn("cloudtrail_apis", inc_rows[0])

            cs_payload = json.loads(cs_json_after_1)
            self.assertEqual(
                list(cs_payload.keys()),
                ["schema_version", "count", "traildiscover_urls", "casestudies"],
            )
            self.assertEqual(cs_payload["schema_version"], "1.0")
            self.assertEqual(cs_payload["count"], len(cs_payload["casestudies"]))
            self.assertEqual(cs_payload["count"], 105)
            self.assertTrue(all("order" not in cs for cs in cs_payload["casestudies"]))
            self.assertIn("secretsmanager:GetSecretValue", cs_payload["traildiscover_urls"])

            with (tmp_root / "dist" / "casestudies.csv").open(encoding="utf-8") as f:
                cs_rows = list(csv.DictReader(f))
            self.assertEqual(len(cs_rows), cs_payload["count"])
            self.assertEqual(list(cs_rows[0].keys()), list(inc_rows[0].keys()))

    def _make_mini_repo(
        self,
        tmp: str,
        yaml_files: dict[str, str],
        readme: str | None = None,
        casestudy_files: dict[str, str] | None = None,
        casestudies_md: str | None = None,
    ) -> Path:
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

        if casestudy_files is not None:
            (root / "data" / "casestudies").mkdir(parents=True)
            for fname, content in casestudy_files.items():
                (root / "data" / "casestudies" / fname).write_text(content, encoding="utf-8")
            if casestudies_md is None:
                casestudies_md = (
                    "## Vendor-reported AWS Customer Security Incident Case Studies\n\n"
                    f"{build.CASESTUDIES_BEGIN_MARKER}\n"
                    "placeholder\n"
                    f"{build.CASESTUDIES_END_MARKER}\n"
                )
            (root / "CASESTUDIES.md").write_text(casestudies_md, encoding="utf-8")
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

    def test_check_detects_casestudies_drift_and_sync(self) -> None:
        inc_yaml = (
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
        cs_yaml = (
            "id: 2026-02-vendor-case\n"
            "name: Vendor IR\n"
            "date: '2026-02'\n"
            "clouds: [aws]\n"
            "ai_assisted: true\n"
            "summary:\n"
            "  root_cause: Exposed IAM key\n"
            "  escalation: Created admin IAM user\n"
            "  impact: Bedrock LLMJacking\n"
            "cloudtrail_apis: [iam:CreateUser, bedrock:InvokeModel]\n"
            "mitre_attack: [T1078.004, T1136.003, T1496.004]\n"
            "sources:\n"
            "  - title: Vendor Report\n"
            "    url: https://example.com/vendor-report\n"
            "    tier: 2\n"
            "    publisher: Vendor IR\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(
                tmp,
                {"2026-01-acme.yaml": inc_yaml},
                casestudy_files={"2026-02-vendor-case.yaml": cs_yaml},
            )
            errs = build.build(root, check=True)
            self.assertTrue(any("CASESTUDIES.md is out of sync" in e for e in errs), errs)

            self.assertEqual(build.build(root, check=False, emit_dist=True), [])
            self.assertEqual(build.build(root, check=True), [])

            cs_md = (root / "CASESTUDIES.md").read_text(encoding="utf-8")
            self.assertIn("| Report | Date | Root Cause | Escalation or Persistence Vector(s) | Impact | Link to details |", cs_md)
            self.assertIn("| Vendor IR | 2026, February | Exposed IAM key |", cs_md)

            cs_json = json.loads((root / "dist" / "casestudies.json").read_text(encoding="utf-8"))
            self.assertEqual(cs_json["count"], 1)
            self.assertEqual(cs_json["casestudies"][0]["id"], "2026-02-vendor-case")
            self.assertIn("bedrock:InvokeModel", cs_json["traildiscover_urls"])

            # Introduce drift in CASESTUDIES.md only
            (root / "CASESTUDIES.md").write_text(cs_md.replace("Vendor IR", "Tampered"), encoding="utf-8")
            errs_after = build.build(root, check=True)
            self.assertEqual(len(errs_after), 1)
            self.assertIn("CASESTUDIES.md is out of sync", errs_after[0])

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
            "aws_services: [ec2, secretsmanager, bedrock]\n"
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

    def test_rejects_mitre_parent_child_duplicates(self) -> None:
        inc_dup = (
            "id: 2026-01-dup-inc\n"
            "name: Dup Inc\n"
            "date: '2026-01'\n"
            "summary:\n"
            "  root_cause: Key leak\n"
            "  escalation: N/A\n"
            "  impact: Exposure\n"
            "mitre_attack: [T1078, T1078.004]\n"
            "sources:\n"
            "  - title: Notice\n"
            "    url: https://example.com/notice\n"
        )
        cs_dup = (
            "id: 2026-02-dup-cs\n"
            "name: Dup Vendor\n"
            "date: '2026-02'\n"
            "summary:\n"
            "  root_cause: Key leak\n"
            "  escalation: N/A\n"
            "  impact: Mining\n"
            "mitre_attack: [T1496, T1496.001]\n"
            "sources:\n"
            "  - title: Report\n"
            "    url: https://example.com/report\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_mini_repo(
                tmp,
                {"2026-01-dup-inc.yaml": inc_dup},
                casestudy_files={"2026-02-dup-cs.yaml": cs_dup},
            )
            errs = build.build(root, check=True)
            joined = "\n".join(errs)
            self.assertIn("2026-01-dup-inc.yaml:mitre_attack: Parent+child duplicate 'T1078' and 'T1078.004'", joined)
            self.assertIn("2026-02-dup-cs.yaml:mitre_attack: Parent+child duplicate 'T1496' and 'T1496.001'", joined)

    def test_stats_report(self) -> None:
        incidents, errors = build.load_and_validate_incidents(ROOT)
        self.assertEqual(errors, [])
        casestudies, cs_errors = build.load_and_validate_casestudies(ROOT)
        self.assertEqual(cs_errors, [])
        self.assertEqual(len(casestudies), 105)

        stats = build.compute_stats(ROOT, incidents)
        self.assertEqual(stats["total"], len(incidents))
        self.assertEqual(stats["fields"]["id"], len(incidents))
        self.assertIn("2026", stats["by_year"])
        rendered = build.format_stats(stats)
        self.assertIn("Schema Fields:", rendered)
        self.assertIn("initial_access", rendered)
        self.assertIn("cloudtrail_apis", rendered)

        cs_stats = build.compute_stats(ROOT, casestudies)
        self.assertEqual(cs_stats["total"], 105)
        self.assertEqual(cs_stats["fields"]["mitre_attack"], 105)
        cs_rendered = build.format_stats(cs_stats, title="Vendor Case Study Coverage Metrics", unit="case study")
        self.assertIn("Vendor Case Study Coverage Metrics (105 total)", cs_rendered)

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
            shutil.copy2(ROOT / "CASESTUDIES.md", tmp_root / "CASESTUDIES.md")
            self.assertEqual(build.build(tmp_root, check=False, emit_dist=True), [])

            nav = json.loads((tmp_root / "dist" / "attack-navigator.json").read_text(encoding="utf-8"))
            self.assertEqual(nav["domain"], "enterprise-attack")
            self.assertEqual(nav["versions"]["layer"], "4.5")
            self.assertGreater(len(nav["techniques"]), 30)
            self.assertTrue(all(t["score"] >= 1 and t["comment"] for t in nav["techniques"]))

            # Verify combined Navigator includes both customer incidents and vendor case studies
            by_id = {t["techniqueID"]: t for t in nav["techniques"]}
            self.assertIn("T1078.004", by_id)
            self.assertIn("[Case Study]", by_id["T1078.004"]["comment"])
            # Technique observed in case studies (e.g., T1014 Rootkit) is present
            self.assertIn("T1014", by_id)

            inc_json = json.loads((tmp_root / "dist" / "incidents.json").read_text(encoding="utf-8"))
            td_urls = inc_json["traildiscover_urls"]
            self.assertIn("secretsmanager:GetSecretValue", td_urls)
            self.assertTrue(td_urls["secretsmanager:GetSecretValue"].startswith("https://traildiscover.cloud/#"))

            cs_json = json.loads((tmp_root / "dist" / "casestudies.json").read_text(encoding="utf-8"))
            cs_td_urls = cs_json["traildiscover_urls"]
            self.assertIn("bedrock:InvokeModel", cs_td_urls)
            self.assertTrue(cs_td_urls["bedrock:InvokeModel"].startswith("https://traildiscover.cloud/#"))


if __name__ == "__main__":
    unittest.main()
