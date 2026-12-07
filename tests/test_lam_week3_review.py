"""Regression checks for Lam's Week 3 cross-scenario deliverables."""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(os.environ.get("NT140_REPO_ROOT", ROOT)).resolve()
REPORT = ROOT / "reports/week3/lam"

sys.path.insert(0, str(ROOT))
from scripts.lam_review_provenance import catalog_collisions
from scripts.lam_week3_review import check_markdown_docs, read_csv, review


def has_upstream_repo() -> bool:
    return (REPO_ROOT / "configs/scenarios.json").is_file()


class LamWeek3ReviewTests(unittest.TestCase):
    @unittest.skipUnless(has_upstream_repo(), "Requires full dev checkout or NT140_REPO_ROOT")
    def test_week3_review_passes_all_checks_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "artifacts"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = review(REPO_ROOT, REPORT, out)
            self.assertEqual(rc, 0)
            checks = read_csv(out / "review_checks.csv")
            self.assertEqual(len(checks), 16)
            self.assertTrue(all(row["status"] == "PASS_ARTIFACT" for row in checks))
            for name in ("detection_matrix_3x3.csv", "cross_scenario_pe_overlap.csv", "review_checks.csv", "review_summary.json", "input_manifest.json"):
                self.assertEqual(
                    (out / name).read_bytes().replace(b"\r\n", b"\n"),
                    (REPORT / "artifacts" / name).read_bytes().replace(b"\r\n", b"\n"),
                    name,
                )

    @unittest.skipUnless(has_upstream_repo(), "Requires full dev checkout or NT140_REPO_ROOT")
    def test_ioc_generator_script_and_module_match_committed_csvs(self):
        expected_all = (REPORT / "ioc_report_all.csv").read_bytes().replace(b"\r\n", b"\n")
        expected_log = (REPORT / "ioc_review_log.csv").read_bytes().replace(b"\r\n", b"\n")
        for base in ([sys.executable, "scripts/prepare_lam_week3_iocs.py"], [sys.executable, "-m", "scripts.prepare_lam_week3_iocs"]):
            with tempfile.TemporaryDirectory() as temp:
                out_dir = Path(temp) / "week3_lam"
                res = subprocess.run(
                    base + ["--repo-root", str(REPO_ROOT), "--report-root", str(out_dir)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual((out_dir / "ioc_report_all.csv").read_bytes().replace(b"\r\n", b"\n"), expected_all)
                self.assertEqual((out_dir / "ioc_review_log.csv").read_bytes().replace(b"\r\n", b"\n"), expected_log)

    def test_ioc_exclusions_and_adjudication_boundaries(self):
        iocs = read_csv(REPORT / "ioc_report_all.csv")
        log = read_csv(REPORT / "ioc_review_log.csv")
        self.assertEqual(len(iocs), 89)
        self.assertFalse(any("nomcom.com" in row["ioc_value"] for row in iocs))
        self.assertFalse(any("147.32.96.69" in row["ioc_value"] for row in iocs))
        self.assertTrue(any(row["proposed_value"] == "147.32.96.69:161" and row["decision"] == "REJECTED_INTERNAL_VICTIM" for row in log))
        freenode = {row["ioc_value"]: row for row in iocs if row["ioc_value"] in ("86.65.39.15:6667", "82.96.64.4:6667")}
        self.assertEqual(len(freenode), 2)
        for row in freenode.values():
            self.assertEqual(row["confidence"], "Contextual")
            self.assertEqual(row["maliciousness_status"], "public_infrastructure_contextual_only")
        vendor_vals = {"down.360safe.com", "122.228.199.134", "115.239.230.39", "e00411558cfbc33288e7aea05b7c2b49d5bf30cfe358ec7ce10ee9b0fc4d2c26"}
        vendor_rows = [row for row in iocs if row["ioc_value"] in vendor_vals]
        self.assertEqual(len(vendor_rows), 4)
        for row in vendor_rows:
            self.assertEqual(row["confidence"], "Contextual")
            self.assertEqual(row["maliciousness_status"], "adjudication_pending_possible_benign_installer")

    def test_pe_hash_overlap_between_s01_and_s13_is_exact(self):
        rows = read_csv(REPORT / "artifacts/cross_scenario_pe_overlap.csv")
        self.assertEqual(len(rows), 19)
        self.assertEqual(sum(r["shared"] == "yes" for r in rows), 5)
        self.assertEqual(sum(r["in_s01"] == "yes" and r["in_s13"] == "no" for r in rows), 7)
        self.assertEqual(sum(r["in_s01"] == "no" and r["in_s13"] == "yes" for r in rows), 7)

    def test_detection_matrix_3x3_keeps_na_and_separates_baseline_from_experimental(self):
        rows = read_csv(REPORT / "artifacts/detection_matrix_3x3.csv")
        self.assertEqual(len(rows), 9)
        by_key = {(r["scenario"], r["rule"]): r for r in rows}
        self.assertEqual((by_key[("S01", "T1571")]["baseline_hits"], by_key[("S01", "T1071.001")]["baseline_hits"], by_key[("S01", "T1105")]["baseline_hits"]), ("52", "69", "16"))
        self.assertEqual(by_key[("S01", "T1071.001")]["r2_v2_experimental_hits"], "83")
        self.assertEqual((by_key[("S13", "T1571")]["baseline_hits"], by_key[("S13", "T1071.001")]["baseline_hits"], by_key[("S13", "T1105")]["baseline_hits"]), ("87", "45", "20"))
        self.assertEqual(by_key[("S13", "T1071.001")]["r2_v2_experimental_hits"], "57")
        for rule in ("T1571", "T1071.001", "T1105"):
            self.assertEqual(by_key[("S04", rule)]["applicability"], "NOT_APPLICABLE")
        for row in rows:
            for metric in ("precision", "recall", "f1", "fpr"):
                self.assertEqual(row[metric], "N/A")

    @unittest.skipUnless(has_upstream_repo(), "Requires full dev checkout or NT140_REPO_ROOT")
    def test_evd_registry_has_no_collision_with_s01_s04_s13_catalogs(self):
        registry = read_csv(REPORT / "evidence_registry.csv")
        alloc_rows = [r for r in registry if int(r["canonical_id"][4:]) >= 48]
        catalogs = [REPO_ROOT / f"analysis/network-forensics/{sid}/packet_evidence.md" for sid in ("S01", "S04", "S13")]
        result = catalog_collisions(alloc_rows, [], catalogs)
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(result["duplicate_catalog_ids"], [])
        with tempfile.TemporaryDirectory() as temp:
            copied = []
            for path in catalogs:
                dst = Path(temp) / f"{path.parent.name}_{path.name}"
                shutil.copyfile(path, dst)
                copied.append(dst)
            with copied[1].open("a", encoding="utf-8") as handle:
                handle.write("\n## EVD-057 — Synthetic collision\n")
            collided = catalog_collisions(alloc_rows, [], copied)
            self.assertTrue(any(item["evidence_id"] == "EVD-057" for item in collided["conflicts"]))

    @unittest.skipUnless(has_upstream_repo(), "Requires full dev checkout or NT140_REPO_ROOT")
    def test_week3_docs_links_naming_and_id_references(self):
        known_findings = {r["canonical_id"] for r in read_csv(REPORT / "finding_registry.csv")}
        known_evidence = {r["canonical_id"] for r in read_csv(REPORT / "evidence_registry.csv")}
        ok, details = check_markdown_docs(REPORT, REPO_ROOT, known_findings, known_evidence)
        self.assertEqual(details["markdown_files"], 3)
        self.assertTrue(ok, details)

    def test_readme_matches_official_scenarios_and_has_no_broken_links(self):
        readme = ROOT / "README.md"
        text = readme.read_text(encoding="utf-8")
        self.assertIn("Scenario 1 (`S01`)", text)
        self.assertIn("Scenario 4 (`S04`)", text)
        self.assertIn("Scenario 13 (`S13`)", text)
        self.assertIn("Botnet-54", text)
        self.assertIn("configs/scenarios.json", text)
        self.assertNotIn("scenario-05", text)
        self.assertNotIn("scenarios.yaml", text)
        self.assertNotIn("contribution_guide.md", text)
        if has_upstream_repo():
            for m in re.finditer(r"\[([^\]]+)\]\(([^)]+)\)", text):
                target = m.group(2)
                if target.startswith(("http://", "https://")):
                    continue
                self.assertTrue((REPO_ROOT / target).exists(), f"Broken README link: {target}")


if __name__ == "__main__":
    unittest.main()
