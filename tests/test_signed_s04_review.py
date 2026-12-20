"""Ensure signed decisions cannot silently certify the remaining population."""
import hashlib
import json
import unittest
from pathlib import Path

from scripts.lam_evaluation import read_csv

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / 'reports/validation/lam/independent_review'


class SignedReviewTests(unittest.TestCase):
    def test_signed_decisions_bind_normalized_truth(self):
        signed_path = REPORT / 'sources/thi_signed_decisions.csv'
        signed = read_csv(signed_path)
        truth = read_csv(REPORT / 'independent_truth.csv')
        self.assertEqual(len(truth), 2)
        for row in truth:
            source = signed[int(row['signed_source_record'].split(':')[1]) - 2]
            for field in ('event_id', 'rule_id', 'dataset_sha256', 'source_sha256', 'source_record', 'reviewer', 'decision_utc'):
                self.assertEqual(row[field], source[field])
            self.assertEqual(row['ground_truth_label'], source['decision'])
            self.assertEqual(row['signed_source_sha256'], hashlib.sha256(signed_path.read_bytes()).hexdigest())
            self.assertIn(row['rule_lock_id'], source['rationale'])

    def test_truth_import_does_not_certify_population_or_resolve_abstentions(self):
        ledger = read_csv(REPORT / 'adjudication_ledger.csv')
        self.assertEqual(len(ledger), 28)
        self.assertEqual(sum(r['ground_truth_label'] == 'POSITIVE' for r in ledger), 1)
        self.assertEqual(sum(r['ground_truth_label'] == 'UNKNOWN' for r in ledger), 27)
        self.assertEqual(sum(r['alert_status'] == 'UNKNOWN' for r in ledger), 6)
        manifest = json.loads((REPORT / 'population_manifest.json').read_text(encoding='utf-8'))
        self.assertFalse(manifest['independent'])
        self.assertFalse(manifest['alert_universe_certified'])
        self.assertEqual(manifest['events_source_sha256'], hashlib.sha256((REPORT / 'adjudication_ledger.csv').read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
