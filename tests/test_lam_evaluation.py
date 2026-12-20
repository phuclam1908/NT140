"""Scientific-evaluation invariants; fixture labels are never published as real metrics."""
import copy
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from scripts.lam_evaluation import (
    LEDGER_FIELDS, digest, read_csv, rule_lock, run, score, timestamp, write_csv, write_json,
)

ROOT = Path(__file__).resolve().parents[1]


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        (self.repo / "rule.py").write_text("# frozen fixture rule\n")
        self.rule = {"rule_id": "FIXTURE", "status": "AVAILABLE", "detection_unit": "http_transaction",
            "direction": "infected_origin_http", "target": "independently adjudicated fixture target",
            "source_adapter": "normalized_csv", "feature_schema": {"score": "integer"},
            "sources": {"rule.py": digest(self.repo / "rule.py")}, "parameters": {"threshold": 1},
            "development_dataset_sha256": ["b" * 64], "rule_author": "fixture rule author"}
        self.rule["lock_id"] = rule_lock(self.rule)
        self.config = {"rules": [self.rule], "source_kind": "SYNTHETIC_TEST_ONLY"}
        self.rows = []
        for number, (event, label, alert) in enumerate([
            ("p1", "POSITIVE", "ALERT"), ("p2", "POSITIVE", "NO_ALERT"),
            ("n1", "NEGATIVE", "ALERT"), ("n2", "NEGATIVE", "NO_ALERT"),
        ], 2):
            row = dict.fromkeys(LEDGER_FIELDS, "")
            row.update(cohort_id="test", scenario="TEST", dataset_id="fixture", dataset_sha256="a" * 64,
                source_path="output.csv", source_record=f"csv_record:{number}", source_event_id=event,
                rule_id="FIXTURE", rule_lock_id=self.rule["lock_id"], detection_unit="http_transaction", event_id=event,
                timestamp_utc=f"2020-01-01T00:00:{number:02d}Z", direction="infected_origin_http", alert_status=alert,
                ground_truth_label=label, ground_truth_unit="http_transaction", truth_source_path="truth.csv",
                truth_source_record=f"csv_record:{number}", verdict={"p1": "TP", "p2": "FN", "n1": "FP", "n2": "TN"}[event],
                evidence_id="FIXTURE_ONLY", frame_ref=f"fixture-frame-{number}", association_status="direct",
                feature_values=json.dumps({"score": 1}), rationale="Independent synthetic test adjudication",
                reviewer="independent fixture reviewer", split="hold-out", independent_verification="CONFIRMED")
            self.rows.append(row)
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        write_csv(self.repo / "truth.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row["source_sha256"] = digest(self.repo / "output.csv")
            row["truth_source_sha256"] = digest(self.repo / "truth.csv")
        self.cohort = {"cohort_id": "test", "rule_id": "FIXTURE", "scenario": "TEST", "dataset_id": "fixture",
            "dataset_sha256": "a" * 64, "split": "hold-out", "applicability": "APPLICABLE",
            "output_status": "VERIFIED_ARTIFACT", "reported_observed_units": 4, "reason": "", "missing_inputs": []}
        for name, ids in (("alert", ["p1", "n1"]), ("positive", ["p1", "p2"]), ("negative", ["n1", "n2"])):
            self.cohort[name + "_universe"] = {"complete": True, "event_ids": ids, "independent": True,
                "reviewer": "independent fixture reviewer", "rationale": "Exhaustive fixture cohort",
                "source_path": "truth.csv", "source_sha256": digest(self.repo / "truth.csv")}
        self.certify_population()

    def certify_population(self):
        write_csv(self.repo / "population.csv", LEDGER_FIELDS, self.rows)
        self.population = {k: self.cohort[k] for k in ("scenario", "dataset_id", "dataset_sha256", "split", "rule_id")}
        self.population.update(schema_version="lam-evaluation-population-v1", complete=True, independent=True,
            independent_verification="CONFIRMED", reviewer="independent fixture reviewer", rationale="Exhaustive fixture source",
            rule_lock_id=self.rule["lock_id"], detection_unit=self.rule["detection_unit"], direction=self.rule["direction"],
            start_timestamp_utc=min(r["timestamp_utc"] for r in self.rows),
            end_timestamp_utc=(max(timestamp(r["end_timestamp_utc"] or r["timestamp_utc"]) for r in self.rows)
                               + timedelta(seconds=1)).isoformat(),
            population_size=len(self.rows), events_source_path="population.csv",
            events_source_sha256=digest(self.repo / "population.csv"),
            sources={"output.csv": digest(self.repo / "output.csv")})
        self.save_population_manifest()

    def save_population_manifest(self):
        write_json(self.repo / "population.json", self.population)
        self.cohort["population_manifest"] = {"source_path": "population.json",
            "source_sha256": digest(self.repo / "population.json")}

    def result(self):
        return score(self.config, [self.cohort], self.rows, self.repo)

    def make_unknown(self, row):
        row.update(ground_truth_label="UNKNOWN", ground_truth_unit="UNDETERMINED", verdict="UNKNOWN",
                   independent_verification="PENDING", truth_source_path="", truth_source_sha256="", truth_source_record="")

    def test_complete_cohort_has_correct_counts_and_metrics(self):
        result = self.result()
        row = result["metrics"][0]
        self.assertEqual([row[k] for k in ("tp", "fp", "tn", "fn")], [1, 1, 1, 1])
        self.assertEqual([row[k] for k in ("precision", "recall", "f1", "fpr")], [.5, .5, .5, .5])
        self.assertEqual(row["status"], "VALIDATED")
        self.assertEqual(len(result["matrices"]), 1)

    def test_abstentions_in_certified_universes(self):
        # p2 and n2 were NO_ALERT. Both now abstain, leaving one TP and one FP.
        for row in self.rows:
            if row["event_id"] in {"p2", "n2"}:
                row.update(alert_status="UNKNOWN", verdict="UNKNOWN")
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row["source_sha256"] = digest(self.repo / "output.csv")
        self.certify_population()
        result = self.result()
        metrics = result["metrics"][0]
        self.assertEqual([metrics[k] for k in ("tp", "fp", "tn", "fn")], [1, 1, 0, 0])
        self.assertEqual([metrics[k] for k in ("precision", "recall", "f1", "fpr")], [.5, "N/A", "N/A", "N/A"])
        self.assertEqual((metrics["selective_recall"], metrics["selective_fpr"]), (1, 1))
        self.assertAlmostEqual(metrics["selective_f1"], 2 / 3)
        self.assertEqual([metrics[k] for k in ("decision_coverage", "abstention_rate",
                                               "positive_decision_coverage", "negative_decision_coverage")], [.5] * 4)
        self.assertEqual(result["matrices"][0]["scope"], "SELECTIVE_DECISIONS_ONLY")
        self.cohort["negative_universe"]["complete"] = False
        metrics = self.result()["metrics"][0]
        self.assertEqual((metrics["selective_fpr"], metrics["negative_decision_coverage"]), ("N/A", "N/A"))

    def test_no_decided_negatives(self):
        for row in self.rows:
            if row["ground_truth_label"] == "NEGATIVE":
                row.update(alert_status="UNKNOWN", verdict="UNKNOWN")
        self.cohort["alert_universe"]["event_ids"] = ["p1"]
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row["source_sha256"] = digest(self.repo / "output.csv")
        self.certify_population()
        metrics = self.result()["metrics"][0]
        self.assertEqual((metrics["negative_decision_coverage"], metrics["negative_abstentions"]), (0, 2))
        self.assertEqual((metrics["fpr"], metrics["selective_fpr"]), ("N/A", "N/A"))
        self.assertEqual((metrics["recall"], metrics["selective_recall"]), (.5, .5))

    def test_missing_labels_and_unknown_are_not_negative(self):
        for row in self.rows:
            self.make_unknown(row)
        result = self.result()
        row = result["metrics"][0]
        self.assertEqual(row["unknown_units"], 4)
        self.assertTrue(all(row[k] == "N/A" for k in ("tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr")))
        self.assertEqual(result["matrices"], [])
        self.rows[0]["ground_truth_label"] = "Background"
        with self.assertRaisesRegex(ValueError, "Invalid label"):
            self.result()

    def test_missing_truth_column_is_rejected(self):
        del self.rows[0]["ground_truth_label"]
        with self.assertRaisesRegex(ValueError, "required columns"):
            self.result()

    def test_zero_denominators_are_na_but_observed_zero_counts_remain_valid(self):
        self.rows = [row for row in self.rows if row["event_id"] == "n2"]
        self.cohort["reported_observed_units"] = 1
        for name in ("positive", "alert"):
            self.cohort[name + "_universe"]["event_ids"] = []
        self.cohort["negative_universe"]["event_ids"] = ["n2"]
        self.certify_population()
        row = self.result()["metrics"][0]
        self.assertEqual((row["tp"], row["fp"], row["tn"], row["fn"]), (0, 0, 1, 0))
        self.assertEqual((row["precision"], row["recall"], row["f1"], row["fpr"]), ("N/A", "N/A", "N/A", 0))

    def test_duplicate_alert_does_not_inflate_counts(self):
        self.rows.append(copy.deepcopy(self.rows[0]))
        row = self.result()["metrics"][0]
        self.assertEqual((row["tp"], row["fp"], row["duplicate_alert_rows"]), (1, 1, 1))
        self.rows[-1]["rationale"] = "Conflicting adjudication"
        with self.assertRaisesRegex(ValueError, "Conflicting duplicate"):
            self.result()

    def test_flow_labels_cannot_become_http_truth(self):
        self.rows[0]["ground_truth_unit"] = "flow"
        with self.assertRaisesRegex(ValueError, "same unit"):
            self.result()
        self.rows[0]["ground_truth_unit"] = "http_transaction"
        self.rows[0]["detection_unit"] = "flow"
        with self.assertRaisesRegex(ValueError, "unit mismatch"):
            self.result()

    def test_overlap_ambiguous_unknown_associations_cannot_be_scored(self):
        for association in ("overlap", "ambiguous", "unknown"):
            self.rows[0]["association_status"] = association
            with self.assertRaisesRegex(ValueError, "direct evidence"):
                self.result()

    def test_pending_independent_verification_cannot_be_tp(self):
        self.rows[0]["independent_verification"] = "PENDING"
        with self.assertRaisesRegex(ValueError, "independent truth"):
            self.result()

    def test_development_capture_cannot_be_called_hold_out(self):
        self.rule["development_dataset_sha256"] = ["a" * 64]
        self.rule["lock_id"] = rule_lock(self.rule)
        for row in self.rows:
            row["rule_lock_id"] = self.rule["lock_id"]
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        write_csv(self.repo / "truth.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row["source_sha256"] = digest(self.repo / "output.csv")
            row["truth_source_sha256"] = digest(self.repo / "truth.csv")
        result = self.result()
        self.assertIn("LEAKAGE", result["metrics"][0]["precision_reason"])
        self.assertEqual(result["matrices"], [])

    def test_recall_does_not_require_negative_controls(self):
        self.cohort["negative_universe"]["complete"] = False
        row = self.result()["metrics"][0]
        self.assertEqual(row["recall"], .5)
        self.assertEqual(row["fpr"], "N/A")

    def test_positive_only_population_measures_recall_without_negative_controls(self):
        self.rows = self.rows[:2]
        self.cohort["reported_observed_units"] = 2
        self.cohort["alert_universe"]["event_ids"] = ["p1"]
        self.cohort["negative_universe"]["complete"] = False
        self.certify_population()
        row = self.result()["metrics"][0]
        self.assertEqual((row["tp"], row["fn"], row["recall"], row["fpr"]), (1, 1, .5, "N/A"))

    def test_incomplete_positive_universe_blocks_recall_and_f1(self):
        self.cohort["positive_universe"]["complete"] = False
        row = self.result()["metrics"][0]
        self.assertEqual((row["precision"], row["recall"], row["f1"]), (.5, "N/A", "N/A"))
        self.assertEqual(self.result()["matrices"], [])

    def test_missing_nonalerted_positive_does_not_disappear_from_denominator(self):
        self.rows = [r for r in self.rows if r["event_id"] != "p2"]
        row = self.result()["metrics"][0]
        self.assertEqual(row["recall"], "N/A")
        self.assertIn("MISSING_LEDGER", row["recall_reason"])

    def test_rule_or_input_hash_mutation_is_rejected(self):
        (self.repo / "rule.py").write_text("# tuned after seeing hold-out\n")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.result()

    def test_unverified_truth_source_and_wrong_verdict_are_rejected(self):
        self.rows[0]["truth_source_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.result()
        self.rows[0]["truth_source_sha256"] = digest(self.repo / "truth.csv")
        self.rows[0]["verdict"] = "FP"
        with self.assertRaisesRegex(ValueError, "Verdict disagrees"):
            self.result()

    def test_timestamp_feature_alert_and_unit_bind_to_real_output(self):
        for key, value in (("timestamp_utc", "2020-01-01T00:00:20Z"), ("direction", "reverse"),
                           ("feature_values", '{"score":2}'), ("alert_status", "NO_ALERT")):
            old = self.rows[0][key]
            self.rows[0][key] = value
            with self.assertRaises(ValueError):
                self.result()
            self.rows[0][key] = old
        self.rows[0]["timestamp_utc"] = "2020-01-01T00:00:02"
        with self.assertRaisesRegex(ValueError, "UTC"):
            self.result()

    def test_not_applicable_http_is_not_zero_performance(self):
        self.rows = []
        self.cohort.update(applicability="NOT_APPLICABLE", reason="Verified no HTTP", reported_observed_units=0)
        row = self.result()["metrics"][0]
        self.assertEqual(row["status"], "NOT_APPLICABLE")
        self.assertTrue(all(row[k] == "N/A" for k in ("tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr")))

    def test_unknown_modules_need_real_contract_and_output(self):
        self.rows = []
        self.rule.update(status="PENDING_HANDOFF", detection_unit="UNSPECIFIED", sources={})
        self.rule["lock_id"] = rule_lock(self.rule)
        row = self.result()["metrics"][0]
        self.assertEqual(row["status"], "BLOCKED_BY_DATA")
        self.assertIn("MODULE_OUTPUT", row["precision_reason"])

    def test_reproduction_is_byte_identical(self):
        config, cohorts, ledger = (self.repo / name for name in ("config.json", "cohorts.json", "ledger.csv"))
        write_json(config, self.config)
        write_json(cohorts, {"cohorts": [self.cohort]})
        write_csv(ledger, LEDGER_FIELDS, self.rows)
        a, b = self.repo / "one", self.repo / "two"
        run(config, cohorts, ledger, self.repo, a)
        run(config, cohorts, ledger, self.repo, b)
        self.assertEqual({p.name: p.read_bytes() for p in a.iterdir()}, {p.name: p.read_bytes() for p in b.iterdir()})

    def test_window_units_need_a_frozen_interval(self):
        self.rule.update(detection_unit="time_window", aggregation_scope="one target per 60-second interval", window_seconds=60)
        self.rule["lock_id"] = rule_lock(self.rule)
        for row in self.rows:
            row.update(detection_unit="time_window", ground_truth_unit="time_window", rule_lock_id=self.rule["lock_id"],
                end_timestamp_utc=(timestamp(row["timestamp_utc"]) + timedelta(seconds=60)).isoformat())
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        write_csv(self.repo / "truth.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row["source_sha256"] = digest(self.repo / "output.csv")
            row["truth_source_sha256"] = digest(self.repo / "truth.csv")
        for name in ("alert", "positive", "negative"):
            self.cohort[name + "_universe"]["source_sha256"] = digest(self.repo / "truth.csv")
        self.certify_population()
        self.assertEqual(self.result()["metrics"][0]["precision"], .5)
        self.rows[0]["end_timestamp_utc"] = self.rows[0]["timestamp_utc"]
        with self.assertRaisesRegex(ValueError, "interval|window"):
            self.result()

    def test_duplicate_units_across_splits_are_leakage(self):
        other = copy.deepcopy(self.cohort)
        other.update(cohort_id="same-data-validation", split="validation")
        duplicates = [dict(row, cohort_id=other["cohort_id"], split="validation") for row in self.rows]
        result = score(self.config, [self.cohort, other], self.rows + duplicates, self.repo)
        self.assertTrue(all("LEAKAGE" in r["precision_reason"] for r in result["metrics"]))
        self.assertEqual(result["matrices"], [])

    def test_complete_claim_without_independent_population_cannot_score(self):
        del self.cohort["population_manifest"]
        row = self.result()["metrics"][0]
        self.assertTrue(all(row[k] == "N/A" for k in ("precision", "recall", "f1", "fpr")))
        self.assertIn("POPULATION_MANIFEST_MISSING", row["recall_reason"])

    def test_independent_positive_cannot_be_omitted_from_ledger_and_universe(self):
        self.rows = [r for r in self.rows if r["event_id"] != "p2"]
        self.cohort["positive_universe"]["event_ids"] = ["p1"]
        with self.assertRaisesRegex(ValueError, "positive universe differs from independent population"):
            self.result()

    def test_independent_negative_cannot_be_omitted_from_ledger_and_universe(self):
        self.rows = [r for r in self.rows if r["event_id"] != "n2"]
        self.cohort["negative_universe"]["event_ids"] = ["n1"]
        with self.assertRaisesRegex(ValueError, "negative universe differs from independent population"):
            self.result()

    def test_population_cannot_shrink_to_match_a_selective_queue(self):
        self.rows = [r for r in self.rows if r["event_id"] != "p2"]
        self.cohort["reported_observed_units"] = 3
        self.cohort["positive_universe"]["event_ids"] = ["p1"]
        self.certify_population()
        with self.assertRaisesRegex(ValueError, "omits or adds in-scope extraction"):
            self.result()

    def test_population_scope_and_size_are_verified(self):
        original = copy.deepcopy(self.population)
        for key, value in (("direction", "reverse"), ("detection_unit", "flow"),
                           ("population_size", 3), ("start_timestamp_utc", "2020-01-01T00:00:03Z")):
            with self.subTest(key=key):
                self.population = original | {key: value}
                self.save_population_manifest()
                with self.assertRaisesRegex(ValueError, "scope|size"):
                    self.result()

    def test_population_hash_and_duplicate_events_are_verified(self):
        original = (self.repo / "population.csv").read_bytes()
        write_csv(self.repo / "population.csv", LEDGER_FIELDS, self.rows + [self.rows[0]])
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.result()
        self.population.update(events_source_sha256=digest(self.repo / "population.csv"), population_size=5)
        self.cohort["reported_observed_units"] = 5
        self.save_population_manifest()
        with self.assertRaisesRegex(ValueError, "Duplicate independent population"):
            self.result()
        (self.repo / "population.csv").write_bytes(original)

    def test_r2_v2_rejects_baseline_http_adapter_even_if_relocked(self):
        self.rule.update(rule_id="T1071.001_R2_V2", source_adapter="http_matrix",
                         alert_field="t1071_001", output_version="r2-v2")
        self.rule["lock_id"] = rule_lock(self.rule)
        self.rows = []
        self.cohort["rule_id"] = self.rule["rule_id"]
        with self.assertRaisesRegex(ValueError, "baseline HTTP flags are forbidden"):
            self.result()

    def test_r2_v2_requires_version_and_lock_on_received_output(self):
        self.rule.update(rule_id="T1071.001_R2_V2", output_version="r2-v2")
        self.rule["lock_id"] = rule_lock(self.rule)
        self.cohort["rule_id"] = self.rule["rule_id"]
        self.rows = []
        row = self.result()["metrics"][0]
        self.assertIn("R2_V2_VERSIONED_OUTPUT_NOT_VERIFIED", row["precision_reason"])

    def test_r2_v2_accepts_only_its_bound_normalized_output(self):
        self.rule.update(rule_id="T1071.001_R2_V2", output_version="r2-v2")
        self.rule["lock_id"] = rule_lock(self.rule)
        self.cohort.update(rule_id=self.rule["rule_id"], output_version="r2-v2", output_rule_lock_id=self.rule["lock_id"])
        for row in self.rows:
            row.update(rule_id=self.rule["rule_id"], rule_lock_id=self.rule["lock_id"])
        write_csv(self.repo / "output.csv", LEDGER_FIELDS, self.rows)
        write_csv(self.repo / "truth.csv", LEDGER_FIELDS, self.rows)
        for row in self.rows:
            row.update(source_sha256=digest(self.repo / "output.csv"), truth_source_sha256=digest(self.repo / "truth.csv"))
        for name in ("alert", "positive", "negative"):
            self.cohort[name + "_universe"]["source_sha256"] = digest(self.repo / "truth.csv")
        self.certify_population()
        self.assertEqual(self.result()["metrics"][0]["precision"], .5)
        self.cohort["output_rule_lock_id"] = "0" * 64
        self.assertEqual(self.result()["metrics"][0]["precision"], "N/A")

    @unittest.skipUnless((ROOT / "reports/week2/lam/sources/handoff/http_transaction_alert_matrix.csv").is_file()
                         and (ROOT / "configs/scenarios.json").is_file(), "Requires full checkout")
    def test_real_import_never_promotes_packet_supported_to_truth(self):
        from scripts.prepare_lam_evaluation import import_queue
        config = json.loads((ROOT / "configs/lam_evaluation.json").read_text(encoding="utf-8"))
        ledger, cohorts = import_queue(ROOT, config, ROOT / "reports/validation/lam")
        self.assertTrue(any(r["packet_validation"] == "packet-supported" for r in ledger))
        self.assertTrue(all(r["ground_truth_label"] == r["verdict"] == "UNKNOWN" for r in ledger))
        self.assertEqual(sum(r["alert_status"] == "ALERT" for r in ledger), 289)
        result = score(config, cohorts, ledger, ROOT)
        self.assertEqual(result["matrices"], [])
        self.assertTrue(all(r[k] == "N/A" for r in result["metrics"] for k in ("precision", "recall", "f1", "fpr")))


if __name__ == "__main__":
    unittest.main()
