"""Regression checks for Lam's IOC provenance and artifact-only reproduction."""
import contextlib
import csv
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.lam_week2_review import review
from scripts.prepare_lam_iocs import build

REPORT = ROOT / "reports/week2/lam"
HANDOFF = REPORT / "sources/handoff"


class LamIocProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.report = Path(self.temp.name) / "report"
        (self.report / "sources").mkdir(parents=True)
        for name in ("week1_ioc_report.csv", "http_pe_responses.csv"):
            shutil.copyfile(REPORT / "sources" / name, self.report / "sources" / name)

    def generate(self):
        with contextlib.redirect_stdout(io.StringIO()):
            build(self.report, HANDOFF)
        with (self.report / "ioc_report.csv").open(newline="", encoding="utf-8") as handle:
            return {row["ioc_id"]: row for row in csv.DictReader(handle)}

    def test_first_seen_and_source_reference_the_earliest_transaction(self):
        rows = self.generate()
        expected = {
            "IOC-004": ("2011-08-10T09:06:38.707651Z", "S01-HTTP-L000003"),
            "IOC-005": ("2011-08-10T09:06:42.826290Z", "S01-HTTP-L000004"),
            "IOC-006": ("2011-08-10T09:06:42.826290Z", "S01-HTTP-L000004"),
            "IOC-007": ("2011-08-10T09:06:51.928362Z", "S01-HTTP-L000006"),
            "IOC-008": ("2011-08-10T09:06:43.758813Z", "S01-HTTP-L000007"),
            "IOC-009": ("2011-08-10T09:06:43.758813Z", "S01-HTTP-L000007"),
        }
        self.assertEqual(len(rows), 58)
        for key, (timestamp, transaction) in expected.items():
            with self.subTest(ioc=key):
                self.assertEqual(rows[key]["first_seen_utc"], timestamp)
                self.assertIn(timestamp, rows[key]["verification_source"])
                self.assertIn(transaction, rows[key]["verification_source"])
                self.assertIn("EVD-054", rows[key]["related_evidence_id"].split(";"))
        self.assertIn("later /sn.php, frame 4491", rows["IOC-005"]["verification_source"])

    def test_failed_syn_sources_reference_the_correct_evidence(self):
        rows = self.generate()
        for key, peer, included, excluded in (
            ("IOC-057", "209.85.225.27:25", ("EVD-013", "EVD-051"), ("EVD-014", "EVD-052")),
            ("IOC-058", "212.117.174.7:4506", ("EVD-014", "EVD-052"), ("EVD-013", "EVD-051")),
        ):
            with self.subTest(ioc=key):
                self.assertEqual(rows[key]["ioc_value"], peer)
                for evidence in included:
                    self.assertIn(evidence, rows[key]["verification_source"])
                for evidence in excluded:
                    self.assertNotIn(evidence, rows[key]["verification_source"])

    def test_script_and_module_invocations_produce_identical_csvs(self):
        outputs = []
        for command in ([sys.executable, "scripts/prepare_lam_iocs.py"], [sys.executable, "-m", "scripts.prepare_lam_iocs"]):
            result = subprocess.run(
                command + ["--report-root", str(self.report), "--handoff-root", str(HANDOFF)],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs.append(tuple((self.report / name).read_bytes() for name in ("ioc_report.csv", "ioc_changes.csv")))
        self.assertEqual(outputs[0], outputs[1])

    def test_artifact_only_run_preserves_logs_and_records_not_run(self):
        out = Path(self.temp.name) / "artifacts"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(review(HANDOFF, REPORT, out), 0)
        names = ("synthetic_tests.log", "lam_synthetic_tests.log")
        self.assertFalse(any((out / name).exists() for name in names))
        for name in names:
            (out / name).write_text("Existing run evidence: " + name, encoding="utf-8")
        before = {name: (out / name).read_bytes() for name in names}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(review(HANDOFF, REPORT, out), 0)
        self.assertEqual(before, {name: (out / name).read_bytes() for name in names})
        summary = json.loads((out / "review_summary.json").read_text())
        self.assertEqual(summary["artifact_checks"], {"PASS_ARTIFACT": 38})
        for key in ("upstream_synthetic_tests", "lam_synthetic_tests"):
            self.assertEqual(summary[key][0]["status"], "NOT_RUN")


if __name__ == "__main__":
    unittest.main()
