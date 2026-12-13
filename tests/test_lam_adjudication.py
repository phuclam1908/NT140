"""Adjudication boundaries: semantic evidence, direction, unit and unknown labels."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts.lam_adjudication import (
    BOT_IP, FLOOD_IP, S04_HASH, flood_facts, frame_blocks, http_case,
    merge_configs, put_source, sha, supported_flood_unit, verify_inputs,
    review_s04_population_unit,
)

ROOT = Path(__file__).resolve().parents[1]


def evidence_fixture():
    command = ('frame.number: 448\nframe.time_epoch: 1313404357.250252000\n'
               'ip.src: 86.65.39.15\nip.dst: 147.32.84.165\ntcp.stream: 1\n'
               'IRC (redacted): PRIVMSG :[.] .udpflood 147.32.96.69 100000 1500 10 161\n')
    first = ('frame.number: 449\nframe.time_epoch: 1313404357.251918000\n'
             'ip.src: 147.32.84.165\nip.dst: 147.32.96.69\nip.flags.mf: True\n')
    udp = ('frame.number: 451\nframe.time_epoch: 1313404357.252098000\n'
           'ip.src: 147.32.84.165\nip.dst: 147.32.96.69\nudp.stream: 8\n')
    ack = ('frame.number: 464\nframe.time_epoch: 1313404357.293160000\n'
           'ip.src: 147.32.84.165\nip.dst: 86.65.39.15\n'
           'IRC (redacted): Sending 100000 packets to: 147.32.96.69\n')
    flow = {'conn_id': 'S04-UDP8', 'src_ip': BOT_IP, 'src_port': '1043', 'dst_ip': FLOOD_IP,
            'dst_port': '161', 'protocol': 'UDP', 'first_frame': '451', 'bytes_dst_to_src': '0',
            'ts_start_utc': '2011-08-15T10:32:37.252098Z', 'ts_end_utc': '2011-08-15T10:51:31.729740Z',
            'packets_dedup': '115274', 'duration_s': '1134.477642'}
    return [S04_HASH + '\n' + command, S04_HASH + '\n' + command + first + udp + ack, [flow],
            'Independent source: UDP length 1 499–1 508 byte',
            'We control this bot. UDP packets to port 161 at 147.32.96.69']


class AdjudicationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = evidence_fixture()

    def test_semantic_command_chain_and_independent_measurements(self):
        facts = flood_facts(*self.fixture)
        self.assertEqual(facts['command_to_first_fragment_seconds'], '0.001666')
        self.assertEqual(facts['datagrams'], 115274)
        self.assertGreater(facts['payload_lower_bound'], 10 * 2 ** 20)
        self.assertGreater(facts['datagrams_per_second'], 100)
        self.assertEqual(facts['victim_impact'], 'UNCONFIRMED')

    def test_matching_numeric_features_without_command_are_insufficient(self):
        self.fixture[0] = self.fixture[0].replace('.udpflood', '.unrelated')
        with self.assertRaisesRegex(ValueError, 'Command target'):
            flood_facts(*self.fixture)

    def test_missing_or_unrelated_acknowledgement_blocks_positive(self):
        self.fixture[1] = self.fixture[1].replace('Sending 100000 packets to:', 'status:')
        with self.assertRaisesRegex(ValueError, 'acknowledgement'):
            flood_facts(*self.fixture)

    def test_command_and_observed_target_must_match(self):
        self.fixture[1] = self.fixture[1].replace('ip.dst: 147.32.96.69', 'ip.dst: 192.0.2.9', 1)
        with self.assertRaisesRegex(ValueError, 'direction/target'):
            flood_facts(*self.fixture)

    def test_first_fragment_is_not_the_reassembled_datagram(self):
        self.fixture[1] = self.fixture[1].replace('1313404357.252098000', '1313404357.251000000')
        with self.assertRaisesRegex(ValueError, 'chronology'):
            flood_facts(*self.fixture)

    def test_duplicate_independent_flow_is_ambiguous(self):
        self.fixture[2].append(copy.deepcopy(self.fixture[2][0]))
        with self.assertRaisesRegex(ValueError, 'Unique independent'):
            flood_facts(*self.fixture)

    def test_flow_timestamp_mismatch_is_rejected(self):
        self.fixture[2][0]['ts_start_utc'] = '2011-08-15T10:32:38.252098Z'
        with self.assertRaisesRegex(ValueError, 'timestamp'):
            flood_facts(*self.fixture)

    def test_reverse_response_evidence_is_not_assumed_absent(self):
        self.fixture[2][0]['bytes_dst_to_src'] = '1'
        with self.assertRaisesRegex(ValueError, 'response-direction'):
            flood_facts(*self.fixture)

    def test_oversized_or_nonfinite_independent_measurement_is_rejected(self):
        self.fixture[2][0]['duration_s'] = 'nan'
        with self.assertRaisesRegex(ValueError, 'Invalid independent'):
            flood_facts(*self.fixture)

    def test_epoch_and_pcap_identity_must_be_consistent(self):
        self.fixture[1] = self.fixture[1].replace(S04_HASH, '0' * 64)
        with self.assertRaisesRegex(ValueError, 'PCAP identity'):
            flood_facts(*self.fixture)

    def test_truth_does_not_depend_on_prediction_or_detector_features(self):
        facts = flood_facts(*self.fixture)
        unit = {'scenario': 'S04', 'source': BOT_IP, 'destination': FLOOD_IP, 'destination_port': '161', 'protocol': 'udp',
                'timestamp_utc': '2011-08-15T10:32:00Z', 'end_timestamp_utc': '2011-08-15T10:33:00Z',
                'direction': 'scoped_originator_to_responder', 'detection_unit': 'time_window'}
        rule = {'rule_id': 'RULE-006', 'window_seconds': 60, 'parameters': {'min_high_volume_payload_bytes': 10 * 2 ** 20}}
        for prediction in ['ALERT', 'NO_ALERT', 'UNKNOWN']:
            self.assertTrue(supported_flood_unit(unit | {'alert_status': prediction, 'feature_values': '{}'}, rule, facts))
        self.assertFalse(supported_flood_unit(unit | {'direction': 'reverse'}, rule, facts))
        self.assertFalse(supported_flood_unit(unit | {'detection_unit': 'flow'}, rule, facts))
        self.assertFalse(supported_flood_unit(unit | {'scenario': 'S13'}, rule, facts))
        # Full flow extends for19minutes; the frozen unit assigns it only to its start bucket.
        later = unit | {'timestamp_utc': '2011-08-15T10:33:00Z', 'end_timestamp_utc': '2011-08-15T10:34:00Z'}
        self.assertFalse(supported_flood_unit(later, rule, facts))
        exfil = rule | {'rule_id': 'RULE-008'}
        self.assertFalse(supported_flood_unit(unit, exfil, facts))

    def test_unknown_http_candidates_do_not_become_truth_automatically(self):
        def row(host, path, rule='T1071.001', port=80, event='S13:HTTP-L000001'):
            return {'feature_values': json.dumps({'http_host': host, 'uri_path': path, 'dst_port': port}),
                    'rule_id': rule, 'event_id': event, 'rationale': ''}
        self.assertEqual(http_case(row('897234kjdsf4523234.com', '/ajax.php')), 'HTTP-AJAX')
        self.assertEqual(http_case(row('down.360safe.com', '/inst.exe', 'T1105')), 'HTTP-INSTALLER')
        self.assertEqual(http_case(row('unknown.test', '/image.gif', 'T1105')), 'HTTP-PE')
        self.assertEqual(http_case(row('200.171.4.222', '/', 'T1571', 6667, 'S01:HTTP-L000029')), 'HTTP-CB2-FIRST')
        cases = json.loads((ROOT / 'reports/validation/lam/adjudication/decisions.json').read_text())['cases']
        self.assertEqual(cases['HTTP-AJAX']['proposed_label'], 'UNKNOWN')
        self.assertEqual(cases['HTTP-INSTALLER']['assessment'], 'BENIGN_ALTERNATIVE_UNVERIFIED')

    def test_config_merge_preserves_locks_and_rejects_identity_or_rule_conflict(self):
        http = {'rules': [{'rule_id': 'T1571', 'lock_id': 'a'}, {'rule_id': 'BEHAVIORAL_PENDING_1'}],
                'datasets': {'a': {'scenario': 'S01', 'sha256': 'x', 'sources': {'http.csv': 'h'}}}}
        behavioral = {'rules': [{'rule_id': 'RULE-004', 'lock_id': 'b'}],
                      'datasets': {'a': {'scenario': 'S01', 'sha256': 'x', 'sources': {'units.csv': 'u'}}}}
        merged = merge_configs(http, behavioral)
        self.assertEqual([r['lock_id'] for r in merged['rules']], ['a', 'b'])
        self.assertEqual(merged['datasets']['a']['sources'], {'http.csv': 'h', 'units.csv': 'u'})
        bad = copy.deepcopy(behavioral)
        bad['datasets']['a']['sha256'] = 'different'
        with self.assertRaisesRegex(ValueError, 'dataset identity'):
            merge_configs(http, bad)
        bad = copy.deepcopy(behavioral)
        bad['rules'][0]['rule_id'] = 'T1571'
        with self.assertRaisesRegex(ValueError, 'Duplicate rule'):
            merge_configs(http, bad)

    def test_source_mutation_and_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'evidence.txt').write_text('independent evidence')
            lock = {'sources': {'repository': {'evidence.txt': {'sha256': sha(root / 'evidence.txt')}}}}
            verify_inputs(lock, {'repository': root})
            (root / 'evidence.txt').write_text('edited after annotation')
            with self.assertRaisesRegex(ValueError, 'source differs'):
                verify_inputs(lock, {'repository': root})
            with self.assertRaisesRegex(ValueError, 'outside workspace'):
                put_source(root, '../escape.txt', [root / 'evidence.txt'])

    def test_duplicate_frame_references_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate frame'):
            frame_blocks('frame.number: 448\nframe.time_epoch: 1\n' * 2)

    def test_published_ledger_keeps_proposals_distinct_from_accepted_truth(self):
        report = ROOT / 'reports/validation/lam/adjudication'
        from scripts.lam_adjudication import read_csv
        ledger = read_csv(report / 'adjudication_ledger.csv')
        decisions = read_csv(report / 'unit_decisions.csv')
        known = [r for r in ledger if r['ground_truth_label'] != 'UNKNOWN']
        self.assertEqual(len(known), 2)
        self.assertEqual({r['rule_id'] for r in known}, {'RULE-006', 'RULE-007'})
        self.assertTrue(all(r['scenario'] == 'S04' and r['association_status'] == 'direct' for r in known))
        self.assertTrue(all(r['ground_truth_label'] == 'UNKNOWN' for r in ledger if r['rule_id'].startswith('T')))
        proposals = [r for r in decisions if r['case_id'] in {'HTTP-CB2-FIRST', 'HTTP-INSTALLER', 'HTTP-GOOGLE'}]
        self.assertTrue(proposals)
        self.assertTrue(all(r['proposed_label'] in {'POSITIVE', 'NEGATIVE'} and r['verdict'] == 'UNKNOWN' for r in proposals))

    def test_published_metrics_are_bounded_to_one_alert_per_supported_cohort(self):
        from scripts.lam_adjudication import read_csv
        report = ROOT / 'reports/validation/lam/adjudication'
        metrics = read_csv(report / 'evaluation/evaluation_metrics.csv')
        measured = [r for r in metrics if r['precision'] != 'N/A']
        self.assertEqual(len(metrics), 26)
        self.assertEqual({r['cohort_id'] for r in measured}, {'S04:RULE-006', 'S04:RULE-007'})
        for r in measured:
            self.assertEqual((r['precision'], r['tp'], r['fp']), ('1.0', '1', '0'))
        self.assertTrue(all(r[k] == 'N/A' for r in metrics for k in ('recall', 'f1', 'fpr')))
        self.assertEqual(read_csv(report / 'evaluation/confusion_matrices.csv'), [])
        self.assertEqual(json.loads((report / 'summary.json').read_text())['independent_attack_observations'], 1)

    def test_population_context_links_exact_starts_but_keeps_truth_unknown(self):
        flow = dict(evidence_fixture()[2][0], conn_id='SMB1', dst_ip='147.32.84.171', dst_port='139', protocol='TCP')
        unit = {'source': BOT_IP, 'destination': '147.32.84.171', 'destination_port': '139', 'protocol': 'tcp',
                'timestamp_utc': '2011-08-15T10:32:00Z', 'end_timestamp_utc': '2011-08-15T10:33:00Z',
                'feature_values': json.dumps({'connection_count': 1, 'first_observation_utc': flow['ts_start_utc'],
                                             'last_observation_utc': flow['ts_start_utc']})}
        result = review_s04_population_unit(unit, [flow])
        self.assertEqual((result['case_id'], result['alignment'], result['ground_truth_label']),
                         ('S04-SMB', 'ALIGNED_START_SET', 'UNKNOWN'))
        reverse = dict(flow, src_ip=flow['dst_ip'], dst_ip=flow['src_ip'])
        self.assertEqual(review_s04_population_unit(unit, [reverse])['alignment'], 'NO_FLOW_ASSOCIATION')
        later = unit | {'timestamp_utc': '2011-08-15T10:33:00Z', 'end_timestamp_utc': '2011-08-15T10:34:00Z'}
        self.assertEqual(review_s04_population_unit(later, [flow])['alignment'], 'OVERLAP_ONLY')

    def test_population_count_disagreement_is_not_a_direct_association(self):
        flow = evidence_fixture()[2][0]
        unit = {'source': BOT_IP, 'destination': FLOOD_IP, 'destination_port': '161', 'protocol': 'udp',
                'timestamp_utc': '2011-08-15T10:32:00Z', 'end_timestamp_utc': '2011-08-15T10:33:00Z',
                'feature_values': json.dumps({'connection_count': 6, 'first_observation_utc': flow['ts_start_utc'],
                                             'last_observation_utc': flow['ts_start_utc']})}
        result = review_s04_population_unit(unit, [flow])
        self.assertEqual(result['alignment'], 'START_SET_MISMATCH')
        self.assertEqual(result['ground_truth_label'], 'UNKNOWN')

    def test_all_remaining_population_units_have_explicit_evidence_review(self):
        from scripts.lam_adjudication import read_csv
        report = ROOT / 'reports/validation/lam/adjudication'
        units = read_csv(report / 'unit_decisions.csv')
        context = read_csv(report / 's04_population_review.csv')
        self.assertEqual(len(context), 54)
        self.assertTrue(all(r['ground_truth_label'] == 'UNKNOWN' and r['source_sha256'] for r in context))
        self.assertTrue(all(r['annotation_status'] != 'NOT_ADJUDICATED' for r in units))
        self.assertEqual(json.loads((report / 'summary.json').read_text())['annotation_statuses']['REVIEWED_UNRESOLVED'], 497)


if __name__ == '__main__':
    unittest.main()
