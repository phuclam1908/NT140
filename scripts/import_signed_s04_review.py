"""Import only Thi's two signed PR #22 decisions; do not certify universes."""
import csv
import hashlib
import io
import json
import re
import subprocess
from pathlib import Path

from scripts.lam_evaluation import read_csv, write_csv, write_json

ROOT = Path(__file__).resolve().parents[1]
REPORT = Path('reports/validation/lam/independent_review')
COMMIT = '6909a8fd2a5b801dd308ef5dc0b2d9e5b8182d89'
SOURCE = 'reports/validation/thi/s04_independent_review/review_decisions.draft.csv'
BINDING = ('cohort_id', 'event_id', 'rule_id', 'dataset_id', 'dataset_sha256',
           'source_path', 'source_sha256', 'source_record', 'timestamp_utc', 'end_timestamp_utc',
           'detection_unit', 'direction', 'association_status', 'alert_status', 'split',
           'evidence_id', 'frame_ref', 'flow_ref')


def validate_binding(row, decision):
    for field in BINDING:
        if row.get(field) != decision[field]:
            raise ValueError(f'Signed decision binding differs: {field}')


def validate_targets(targets, truth, manifest):
    locks = {r['rule_id']: r['rule_lock_id'] for r in truth}
    for name, rows in targets.items():
        for row in rows:
            if row['rule_id'] not in locks or row['cohort_id'] != 'S04:' + row['rule_id']:
                raise ValueError(f'{name}: invalid cohort or rule_id')
            # The original review forms predate the rule_lock_id column.
            if 'rule_lock_id' in row and row['rule_lock_id'] != locks[row['rule_id']]:
                raise ValueError(f'{name}: rule_lock_id differs')
        expected = truth if name == 'review_decisions.csv' else [r for r in truth if r['rule_id'] == 'RULE-006']
        for confirmed in expected:
            matches = [r for r in rows if r['event_id'] == confirmed['event_id']]
            if len(matches) != 1:
                raise ValueError(f'{name}: missing or duplicate signed event')
            row = matches[0]
            validate_binding(row, confirmed)
            if row['alignment'] != 'direct' or row['proposed_label'] != 'POSITIVE':
                raise ValueError(f'{name}: signed target alignment or proposal differs')
            refs = [(r['source_path'], r['source_record']) for r in rows]
            if refs.count((row['source_path'], row['source_record'])) != 1:
                raise ValueError(f'{name}: duplicate source record')
    ledger = targets['adjudication_ledger.csv']
    if len(ledger) != manifest['population_size'] or len({r['event_id'] for r in ledger}) != len(ledger):
        raise ValueError('S04 population size or uniqueness differs')
    for row in ledger:
        for field in ('rule_id', 'dataset_id', 'dataset_sha256', 'direction', 'detection_unit', 'split'):
            if row[field] != manifest[field]:
                raise ValueError(f'S04 population binding differs: {field}')
        if (row['cohort_id'] != 'S04:RULE-006' or row['source_path'] != manifest['enumeration_checked_against']
                or manifest['sources'].get(row['source_path']) != row['source_sha256']):
            raise ValueError('S04 population source differs')


def run(root=ROOT):
    report = root / REPORT
    raw = subprocess.check_output(['git', 'show', f'{COMMIT}:{SOURCE}'], cwd=root)
    snapshot = report / 'sources/thi_signed_decisions.csv'
    signed = list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    base = read_csv(root / 'reports/validation/lam/adjudication/adjudication_ledger.csv')
    bindings = {(r['cohort_id'], r['event_id']): r for r in base}
    if len(bindings) != len(base):
        raise ValueError('Duplicate base event')
    if len(signed) != 2 or {r['rule_id'] for r in signed} != {'RULE-006', 'RULE-007'}:
        raise ValueError('Expected exactly two signed S04 decisions')
    truth = []
    for number, decision in enumerate(signed, 2):
        key = decision['cohort_id'], decision['event_id']
        if key not in bindings:
            raise ValueError('Missing base event')
        row = bindings[key].copy()
        validate_binding(row, decision)
        lock = re.search(r'Frozen lock ([0-9a-f]{64})\.$', decision['rationale'])
        if not lock or row['rule_lock_id'] != lock[1]:
            raise ValueError('Signed decision binding differs: rule_lock_id')
        if (decision['reviewer'] != 'thithikawaii' or decision['decision'] != 'POSITIVE'
                or decision['decision_utc'] != '2026-12-19T01:07:02Z'
                or row['scenario'] != 'S04' or row['source_event_id'] != decision['event_id']):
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
    manifest = json.loads((report / 'population_manifest.json').read_text(encoding='utf-8'))
    locks = {r['rule_id']: r['rule_lock_id'] for r in truth}
    if manifest['rule_lock_id'] != locks['RULE-006'] or manifest['scenario'] != 'S04':
        raise ValueError('S04 manifest lock or scenario differs')
    targets = {name: read_csv(report / name) for name in ('review_decisions.csv', 'adjudication_ledger.csv')}
    validate_targets(targets, truth, manifest)
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_bytes(raw)
    write_csv(report / 'independent_truth.csv', list(truth[0]), truth)
    truth_sha = hashlib.sha256((report / 'independent_truth.csv').read_bytes()).hexdigest()
    accepted = {(r['cohort_id'], r['event_id']): (n, r) for n, r in enumerate(truth, 2)}
    for name, rows in targets.items():
        for row in rows:
            row['rule_lock_id'] = locks[row['rule_id']]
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
    manifest['events_source_sha256'] = hashlib.sha256((report / 'adjudication_ledger.csv').read_bytes()).hexdigest()
    write_json(report / 'population_manifest.json', manifest)
    write_json(report / 'signed_review_receipt.json', dict(source_commit=COMMIT, source_path=SOURCE,
               snapshot_sha256=hashlib.sha256(raw).hexdigest(), accepted_decisions=2,
               independent_observations=1, population_certification='PENDING_HUMAN_REVIEW',
               performance='BLOCKED_BY_DATA'))


if __name__ == '__main__':
    run()
