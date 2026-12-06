"""Regression coverage for catalog allocation, packet roles and portable locks."""
import csv
import hashlib
import json
import re
import shutil
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.lam_review_provenance import catalog_collisions, frame_errors, input_name, locked_bytes
from scripts.lam_week2_review import lam_review_tables, read_csv

REPORT = ROOT / "reports/week2/lam"


class LamReviewProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = read_csv(REPORT / "sources/handoff/http_transaction_alert_matrix.csv")
        cls.audit = read_csv(REPORT / "sources/handoff/label_audit_for_lam.csv")
        cls.references = {r["transaction_id"]: r for r in read_csv(REPORT / "sources/frame_reference.csv")}
        cls.registry = read_csv(REPORT / "evidence_registry.csv")
        cls.aliases = read_csv(REPORT / "evidence_aliases.csv")

    def cases(self, references=None):
        return {r["case_id"]: r for r in lam_review_tables(self.matrix, self.audit, self.references if references is None else references)[1]}

    def test_correct_http_frames_are_checked(self):
        cases = self.cases()
        for name, expected in {"LAM-TC-10": ("45", "48"), "LAM-TC-11": ("63228", "63231"), "LAM-TC-12": ("81166", "81169")}.items():
            with self.subTest(case=name):
                self.assertEqual((cases[name]["request_frame"], cases[name]["response_frame"]), expected)
                self.assertEqual(cases[name]["frame_status"], "PASS_REFERENCE")

    def test_wrong_frames_fail_even_when_all_rule_flags_match(self):
        references = deepcopy(self.references)
        for name, request, response in (("S01-HTTP-L000001", "37", "50"), ("S01-HTTP-L000512", "63221", ""), ("S01-HTTP-L000656", "81158", "")):
            references[name].update(request_frame=request, response_frame=response)
        cases = self.cases(references)
        for name in ("LAM-TC-10", "LAM-TC-11", "LAM-TC-12"):
            row = cases[name]
            self.assertTrue(all(row["expected_" + rule] == row["actual_" + rule] for rule in ("r1", "r2", "r3")))
            self.assertEqual(row["status"], "FAIL")
            self.assertEqual(row["frame_status"], "FAIL")

    def test_upstream_code_lock_accepts_eol_conversion_but_rejects_edits(self):
        original = b"print('pinned source')\n"
        expected = hashlib.sha1(b"blob " + str(len(original)).encode() + b"\0" + original).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source.py"
            for content in (original, original.replace(b"\n", b"\r\n")):
                path.write_bytes(content)
                self.assertEqual(locked_bytes(path, expected, "git_blob_sha"), original)
            path.write_bytes(b"print('different source')\r\n")
            with self.assertRaises(ValueError):
                locked_bytes(path, expected, "git_blob_sha")

    def test_crlf_snapshot_lock_preserves_its_canonical_bytes(self):
        original = b"name,value\r\nfixture,1\r\n"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source.csv"
            path.write_bytes(original.replace(b"\r\n", b"\n"))
            self.assertEqual(locked_bytes(path, hashlib.sha256(original).hexdigest(), "sha256"), original)

    def test_manifest_uses_relative_posix_names_for_external_source_roots(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            source = Path(temp) / "external-source"
            relative = "src/detection/rule.py"
            name = input_name(source / relative, root, root / "report", root / "handoff", source, {relative})
            self.assertEqual(name, "source-root/" + relative)
            self.assertNotIn("\\", name)
            self.assertFalse(Path(name).is_absolute())

    def test_allocations_do_not_collide_with_merged_dev_catalogs(self):
        catalogs = sorted((ROOT / "analysis/network-forensics").glob("S??/packet_evidence.md"))
        if not catalogs:
            catalogs = sorted((REPORT / "sources/catalogs").glob("S??_packet_evidence.md"))
        self.assertGreaterEqual(len(catalogs), 3)
        result = catalog_collisions(self.registry, self.aliases, catalogs)
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(result["duplicate_catalog_ids"], [])
        self.assertEqual(result["allocated_ids"], [f"EVD-{i:03d}" for i in range(48, 56)])
        self.assertIn("EVD-028", result["upstream_ids"])

    def test_catalog_collision_is_detected_before_future_allocation(self):
        with tempfile.TemporaryDirectory() as temp:
            catalogs = []
            for original in (REPORT / "sources/catalogs").glob("S??_packet_evidence.md"):
                target = Path(temp) / original.name
                shutil.copyfile(original, target)
                catalogs.append(target)
            target = Path(temp) / "S04_packet_evidence.md"
            with target.open("a", encoding="utf-8") as handle:
                handle.write("\n## EVD-048 — Another scenario's evidence\n")
            result = catalog_collisions(self.registry, self.aliases, catalogs)
            self.assertTrue(any(row["evidence_id"] == "EVD-048" for row in result["conflicts"]))

    def test_markdown_evidence_references_include_slash_shorthand(self):
        known = {row["canonical_id"] for row in self.registry}
        for filename in ("attack_mapping.md", "test_matrix.md"):
            content = (REPORT / filename).read_text(encoding="utf-8")
            chains = re.findall(r"\bEVD-(\d{3}(?:/\d{3})*)\b", content)
            self.assertTrue(chains, filename + " contains no evidence references")
            references = {"EVD-" + number for chain in chains for number in chain.split("/")}
            self.assertEqual(references - known, set(), filename + " has stale or unknown evidence IDs")

    def test_packet_join_uses_tuple_time_and_http_fields_instead_of_run_uid(self):
        case = self.cases()["LAM-TC-11"]
        transaction = next(r for r in self.matrix if r["transaction_id"] == case["transaction_id"])
        packet = next(r for r in read_csv(REPORT / "sources/catalogs/S01_alert_packet_validation.csv") if r["transaction_id"] == case["transaction_id"])
        self.assertNotEqual(packet["zeek_uid"], transaction["zeek_uid"])
        reference = self.references[case["transaction_id"]]
        self.assertEqual(frame_errors(case, transaction, reference), [])
        wrong = dict(reference, src_port="9999", http_ts_utc="2011-08-10T10:13:54.203917Z")
        self.assertTrue(frame_errors(case, transaction, wrong))


if __name__ == "__main__":
    unittest.main()
