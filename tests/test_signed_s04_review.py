"""Ensure signed decisions cannot silently certify the remaining population."""
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.import_signed_s04_review import run
from scripts.lam_evaluation import read_csv, write_csv

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / 'reports/validation/lam/independent_review'


class SignedReviewTests(unittest.TestCase):
    def test_drift_rejected_before_writing_any_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / REPORT.relative_to(ROOT)
            shutil.copytree(REPORT, report)
            base = report.parent / 'adjudication/adjudication_ledger.csv'
            base.parent.mkdir()
            shutil.copyfile(REPORT.parent / 'adjudication/adjudication_ledger.csv', base)
            signed = (report / 'sources/thi_signed_decisions.csv').read_bytes()
            with patch('scripts.import_signed_s04_review.subprocess.check_output', return_value=signed):
                run(root)
                for path in (base, report / 'adjudication_ledger.csv', report / 'review_decisions.csv'):
                    original = path.read_bytes()
                    for field in ('event_id', 'cohort_id', 'rule_id', 'rule_lock_id', 'dataset_id',
                                  'dataset_sha256', 'source_path', 'source_sha256', 'source_record',
                                  'timestamp_utc', 'end_timestamp_utc', 'direction', 'detection_unit',
                                  'alert_status', 'split', 'association_status', 'frame_ref'):
                        with self.subTest(path=path.name, field=field):
                            rows = read_csv(path)
                            target = next(r for r in rows if r['cohort_id'] == 'S04:RULE-006'
                                          and r['alert_status'] == 'ALERT')
                            target[field] = 'drift'
                            write_csv(path, list(target), rows)
                            before = {p: p.read_bytes() for p in report.glob('*') if p.is_file()}
                            with self.assertRaises(ValueError):
                                run(root)
                            self.assertTrue(all(p.read_bytes() == data for p, data in before.items()))
                            path.write_bytes(original)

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
