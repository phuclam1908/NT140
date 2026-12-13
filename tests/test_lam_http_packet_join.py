import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import lam_adjudication as adj


class PacketJoinTests(unittest.TestCase):
    def setUp(self):
        self.packet = dict(scenario='S01', rule='T1571', transaction_id='tx', frame='1',
                           response_frame='2', tcp_stream='3', src_ip='a', dst_ip='b',
                           src_port='1100', dst_port='888', method='GET', rule_field_present='yes',
                           verdict='packet-supported', ts_utc='2011-01-01T00:00:00Z')
        self.row = dict(scenario='S01', rule_id='T1571', source_event_id='tx', event_id='event',
                        detection_unit='http_transaction', alert_status='ALERT', timestamp_utc=self.packet['ts_utc'],
                        feature_values='{"src_ip":"a","dst_ip":"b","src_port":1100,"dst_port":888,"method":"GET"}',
                        flow_association_status='unknown', ground_truth_label='UNKNOWN',
                        packet_validation='packet-supported')

    def join(self, ledger, packets):
        with patch.object(adj, 'read_csv', side_effect=[[self.packet], packets]):
            return adj.http_packet_observations(Path('.'), ledger)

    def test_duplicate_key(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate ledger alert key'):
            self.join([self.row, dict(self.row, event_id='other')], [self.packet])

    def test_missing_record(self):
        with self.assertRaisesRegex(ValueError, 'no forensic review'):
            self.join([self.row], [])

    def test_metadata_mismatches(self):
        for field, value in dict(src_ip='c', dst_ip='d', src_port='12', dst_port='80',
                                 method='POST', ts_utc='2011-01-01T00:00:01Z',
                                 rule_field_present='no', verdict='cannot-verify').items():
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'metadata mismatch'):
                self.join([self.row], [dict(self.packet, **{field: value})])

    def test_packet_verdict_preserves_unknown(self):
        for verdict in ('packet-supported', 'cannot-verify'):
            row = dict(self.row, packet_validation=verdict)
            before = copy.deepcopy(row)
            result = self.join([row], [dict(self.packet, verdict=verdict)])
            self.assertEqual(result[0]['target_truth'], 'UNKNOWN')
            self.assertEqual(row, before)
