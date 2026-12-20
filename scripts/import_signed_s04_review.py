"""Import only Thi's two signed PR #22 decisions; do not certify universes."""
import hashlib
import json
import subprocess
from pathlib import Path

from scripts.lam_evaluation import read_csv, write_csv, write_json

ROOT = Path(__file__).resolve().parents[1]
REPORT = Path('reports/validation/lam/independent_review')
COMMIT = '6909a8fd2a5b801dd308ef5dc0b2d9e5b8182d89'
SOURCE = 'reports/validation/thi/s04_independent_review/review_decisions.draft.csv'


def run(root=ROOT):
    report = root / REPORT
    raw = subprocess.check_output(['git', 'show', f'{COMMIT}:{SOURCE}'], cwd=root)
    snapshot = report / 'sources/thi_signed_decisions.csv'
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_bytes(raw)
    signed = read_csv(snapshot)
    base = read_csv(root / 'reports/validation/lam/adjudication/adjudication_ledger.csv')
    bindings = {(r['cohort_id'], r['event_id']): r for r in base}
    if len(signed) != 2 or {r['rule_id'] for r in signed} != {'RULE-006', 'RULE-007'}:
        raise ValueError('Expected exactly two signed S04 decisions')
    truth = []
    for number, decision in enumerate(signed, 2):
        row = bindings[decision['cohort_id'], decision['event_id']].copy()
        for field in ('dataset_sha256', 'source_path', 'source_sha256', 'source_record',
                      'timestamp_utc', 'end_timestamp_utc', 'direction', 'detection_unit', 'alert_status'):
            if row[field] != decision[field]:
                raise ValueError('Signed decision binding differs: ' + field)
        if (decision['reviewer'] != 'thithikawaii' or decision['decision'] != 'POSITIVE'
                or decision['decision_utc'] != '2026-12-19T01:07:02Z'
                or row['rule_lock_id'] not in decision['rationale']):
            raise ValueError('Missing signed reviewer, timestamp or rule lock')
        row.update(ground_truth_label='POSITIVE', ground_truth_unit=row['detection_unit'],
                   verdict='TP', reviewer=decision['reviewer'], independent_verification='CONFIRMED',
                   rationale=decision['rationale'], decision_utc=decision['decision_utc'],
                   review_mode='HUMAN_REVIEW_OF_RAW_PCAP', human_approval='PR22_SIGNED_DECISION',
                   verification_scope='Two event/rule decisions on one S04-UDP8 development observation',
                   signed_source_path=snapshot.relative_to(root).as_posix(),
                   signed_source_sha256=hashlib.sha256(raw).hexdigest(), signed_source_record=f'csv_record:{number}',
                   reviewer_evidence_ref=decision['reviewer_evidence_ref'])
        truth.append(row)
    write_csv(report / 'independent_truth.csv', list(truth[0]), truth)
    truth_sha = hashlib.sha256((report / 'independent_truth.csv').read_bytes()).hexdigest()
    accepted = {(r['cohort_id'], r['event_id']): (n, r) for n, r in enumerate(truth, 2)}
    for name in ('review_decisions.csv', 'adjudication_ledger.csv'):
        rows = read_csv(report / name)
        for row in rows:
            match = accepted.get((row['cohort_id'], row['event_id']))
            if match:
                number, confirmed = match
                row.update(ground_truth_label='POSITIVE', verdict='TP', reviewer=confirmed['reviewer'],
                           verification_status='CONFIRMED', decision='POSITIVE',
                           rationale=confirmed['rationale'], decision_utc=confirmed['decision_utc'],
                           reviewer_evidence_ref=confirmed['reviewer_evidence_ref'],
                           truth_source_path=(REPORT / 'independent_truth.csv').as_posix(),
                           truth_source_sha256=truth_sha, truth_source_record=f'csv_record:{number}')
        fields = list(dict.fromkeys(k for row in rows for k in row))
        write_csv(report / name, fields, rows)
    manifest = json.loads((report / 'population_manifest.json').read_text(encoding='utf-8'))
    manifest['events_source_sha256'] = hashlib.sha256((report / 'adjudication_ledger.csv').read_bytes()).hexdigest()
    write_json(report / 'population_manifest.json', manifest)
    write_json(report / 'signed_review_receipt.json', dict(source_commit=COMMIT, source_path=SOURCE,
               snapshot_sha256=hashlib.sha256(raw).hexdigest(), accepted_decisions=2,
               independent_observations=1, population_certification='PENDING_HUMAN_REVIEW',
               performance='BLOCKED_BY_DATA'))


if __name__ == '__main__':
    run()
