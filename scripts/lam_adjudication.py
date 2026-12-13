#!/usr/bin/env python3
"""Reproduce Lâm's evidence adjudication; preserve unsupported target labels."""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import importlib.util
import json
import math
import re
import shutil
from collections import Counter
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = 'reports/validation/lam/adjudication'
CAPTURE = 'reports/section4/quy/generated/cross-scenario-v1.1'
FLOOD_IP = '147.32.96.69'
BOT_IP = '147.32.84.165'
S04_HASH = '6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8'


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read_csv(path):
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    if any(None in r or any(v is None for v in r.values()) for r in rows):
        raise ValueError('Malformed CSV')
    return rows


def write_csv(path, rows, fields):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fields, extrasaction='ignore', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n')


def utc(value):
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None or stamp.utcoffset() != timedelta():
        raise ValueError('Explicit UTC required')
    return stamp


def frame_blocks(text):
    result = {}
    for block in re.split(r'(?m)(?=^frame.number: )', text):
        match = re.match(r'frame.number: (\d+)\n', block)
        if match:
            number = int(match[1])
            if number in result:
                raise ValueError('Duplicate frame record')
            result[number] = dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line)
    return result


def flood_facts(command_text, packet_text, connections, overview, readme):
    """Semantic oracle uses operator intent, acknowledgement and independent forensics."""
    command_frames, frames = frame_blocks(command_text), frame_blocks(packet_text)
    try:
        cmd, first, datagram, ack = (frames[n] for n in (448, 449, 451, 464))
        command = command_frames[448]
    except KeyError as exc:
        raise ValueError('Command/traffic/acknowledgement chain incomplete') from exc
    match = re.search(r'\.udpflood ([\d.]+) (\d+) (\d+) (\d+) (\d+)', command.get('IRC (redacted)', ''))
    if not match or match[1] != FLOOD_IP or int(match[5]) != 161:
        raise ValueError('Command target/port mismatch')
    if command != cmd or command.get('ip.dst') != BOT_IP or command.get('tcp.stream') != '1':
        raise ValueError('Controller-to-bot command identity mismatch')
    acknowledgement = ack.get('IRC (redacted)', '')
    if f'Sending 100000 packets to: {FLOOD_IP}' not in acknowledgement or ack.get('ip.src') != BOT_IP:
        raise ValueError('Bot acknowledgement missing or unrelated')
    for frame in (first, datagram):
        if frame.get('ip.src') != BOT_IP or frame.get('ip.dst') != FLOOD_IP:
            raise ValueError('Traffic direction/target mismatch')
    times = {n: Decimal(frames[n]['frame.time_epoch']) for n in (448, 449, 451, 464)}
    if not times[448] < times[449] < times[451] < times[464] or times[449] - times[448] != Decimal('.001666'):
        raise ValueError('Command-to-traffic chronology mismatch')
    if datagram.get('udp.stream') != '8' or first.get('ip.flags.mf') != 'True':
        raise ValueError('First fragment/reassembled stream mismatch')
    matches = [r for r in connections if r['conn_id'] == 'S04-UDP8']
    if len(matches) != 1:
        raise ValueError('Unique independent directed flow required')
    flow = matches[0]
    if (flow['src_ip'], flow['src_port'], flow['dst_ip'], flow['dst_port'], flow['protocol']) != (
            BOT_IP, '1043', FLOOD_IP, '161', 'UDP') or flow['first_frame'] != '451':
        raise ValueError('Independent flow tuple/frame mismatch')
    if flow['bytes_dst_to_src'] != '0':
        raise ValueError('Independent response-direction evidence changed')
    expected_start = datetime.fromtimestamp(float(times[451]), timezone.utc)
    if abs((utc(flow['ts_start_utc']) - expected_start).total_seconds()) > .000001:
        raise ValueError('Independent flow timestamp mismatch')
    compact = re.sub(r'\s+', '', overview)
    lengths = re.search(r'UDPlength(\d+)[–-](\d+)byte', compact)
    if not lengths:
        raise ValueError('Independent UDP datagram-length bounds missing')
    length_min, length_max = map(int, lengths.groups())
    packets, duration = int(flow['packets_dedup']), float(flow['duration_s'])
    if not 8 < length_min <= length_max or packets <= 0 or not math.isfinite(duration) or duration <= 0:
        raise ValueError('Invalid independent packet/length/duration measurements')
    if 'We control this bot' not in readme or FLOOD_IP not in readme or 'UDP packets to port 161' not in readme:
        raise ValueError('Experiment/operator intent provenance missing')
    if S04_HASH not in packet_text or S04_HASH not in command_text:
        raise ValueError('PCAP identity differs across independent artifacts')
    return {'source': BOT_IP, 'source_port': 1043, 'destination': FLOOD_IP, 'destination_port': 161,
            'protocol': 'udp', 'first_observation_utc': flow['ts_start_utc'],
            'flow_end_utc': flow['ts_end_utc'], 'flow_ref': 'S04-UDP8;udp.stream=8',
            'command_frame': 448, 'first_ip_fragment_frame': 449, 'first_reassembled_udp_frame': 451,
            'acknowledgement_frame': 464, 'command_to_first_fragment_seconds': '0.001666',
            'datagrams': packets, 'duration_seconds': duration, 'datagrams_per_second': packets / duration,
            'reverse_observed_bytes': 0,
            'udp_length_min': length_min, 'udp_length_max': length_max,
            'payload_lower_bound': packets * (length_min - 8), 'payload_upper_bound': packets * (length_max - 8),
            'volume_scope': 'full connection lifecycle assigned by connection start, not traffic confined to60seconds',
            'verification_scope': 'independent published artifacts; no raw-PCAP rerun', 'victim_impact': 'UNCONFIRMED'}


def supported_flood_unit(original, rule, facts):
    if original.get('scenario') != 'S04':
        return False
    if (original.get('source'), original.get('destination'), original.get('destination_port'), original.get('protocol')) != (
            facts['source'], facts['destination'], str(facts['destination_port']), facts['protocol']):
        return False
    start, end = utc(original['timestamp_utc']), utc(original['end_timestamp_utc'])
    first = utc(facts['first_observation_utc'])
    if (original.get('detection_unit') != 'time_window'
            or original.get('direction') != 'scoped_originator_to_responder'
            or (end - start).total_seconds() != rule['window_seconds']):
        return False
    if not start <= first < end:
        return False
    if rule['rule_id'] == 'RULE-006':
        return facts['payload_lower_bound'] >= rule['parameters']['min_high_volume_payload_bytes']
    if rule['rule_id'] == 'RULE-007':
        return (facts['datagrams'] >= rule['parameters']['min_flood_originator_packets']
                and facts['duration_seconds'] >= rule['parameters']['min_flood_duration_seconds']
                and facts['datagrams_per_second'] >= rule['parameters']['min_flood_packets_per_second']
                and facts['reverse_observed_bytes'] == 0)
    return False


def http_case(row):
    features = json.loads(row['feature_values'])
    if features['dst_port'] == 6667:
        return 'HTTP-CB2-FIRST' if row['event_id'] in {'S01:HTTP-L000029', 'S13:HTTP-L000017'} else 'HTTP-CB2-OTHER'
    if features['uri_path'] == '/ajax.php':
        return 'HTTP-AJAX'
    if '360safe' in features['http_host'] and features['uri_path'] == '/inst.exe':
        return 'HTTP-INSTALLER'
    if 'Google/update context' in row['rationale']:
        return 'HTTP-GOOGLE'
    if row['rule_id'] == 'T1105':
        return 'HTTP-PE'
    if features['uri_path'] == '/sn.php':
        return 'HTTP-SN'
    if features['uri_path'] == '/list.php':
        return 'HTTP-LIST'
    if features['http_host'] == 'finalcortex.com':
        return 'HTTP-FINALCORTEX'
    return 'HTTP-OTHER'


def review_s04_population_unit(original, connections):
    """Check every remaining provided S04 unit; context is never a truth label."""
    start, end = utc(original['timestamp_utc']), utc(original['end_timestamp_utc'])
    features = json.loads(original['feature_values'])
    first, last = utc(features['first_observation_utc']), utc(features['last_observation_utc'])
    matches, overlaps = [], []
    for number, flow in enumerate(connections, 2):
        if (flow['src_ip'], flow['dst_ip'], flow['dst_port'], flow['protocol'].lower()) != (
                original['source'], original['destination'], original['destination_port'], original['protocol']):
            continue
        beginning, ending = utc(flow['ts_start_utc']), utc(flow['ts_end_utc'])
        reference = dict(flow, source_record=f'csv_record:{number}')
        if start <= beginning < end:
            matches.append(reference)
        elif beginning < end and ending >= start:
            overlaps.append(reference)
    count_matches = len(matches) == features['connection_count']
    stamps_match = bool(matches) and (
        abs((min(utc(f['ts_start_utc']) for f in matches) - first).total_seconds()) <= .001
        and abs((max(utc(f['ts_start_utc']) for f in matches) - last).total_seconds()) <= .001)
    alignment = ('ALIGNED_START_SET' if count_matches and stamps_match else
                 'START_SET_MISMATCH' if matches else 'OVERLAP_ONLY' if overlaps else 'NO_FLOW_ASSOCIATION')
    src, dst, port, proto = (original[k] for k in ('source', 'destination', 'destination_port', 'protocol'))
    if proto == 'tcp' and port == '6667':
        cid = 'S04-IRC'
    elif proto == 'udp' and port == '53':
        cid = 'S04-DNS'
    elif proto == 'tcp' and port == '139':
        cid = 'S04-SMB'
    elif proto == 'udp' and port in {'137', '138'}:
        cid = 'S04-NETBIOS'
    elif proto == 'tcp' and port == '80':
        cid = 'S04-HTTP-RESIDUAL'
    elif proto == 'tcp' and port == '2869':
        cid = 'S04-PORT2869'
    elif proto == 'tcp' and port == '21' and dst == BOT_IP and src != BOT_IP:
        cid = 'S04-FTP-INBOUND'
    elif proto == 'udp' and dst == BOT_IP and src != BOT_IP and port in {'0', '161'}:
        cid = 'S04-SNMP-INBOUND'
    else:
        cid = 'S04-OTHER-CONTEXT'
    refs = matches or overlaps
    return {'case_id': cid, 'source': src, 'destination': dst, 'destination_port': port, 'protocol': proto,
            'timestamp_utc': original['timestamp_utc'], 'end_timestamp_utc': original['end_timestamp_utc'],
            'zeek_connections': features['connection_count'], 'independent_starts': len(matches),
            'independent_overlaps': len(overlaps), 'alignment': alignment,
            'independent_flow_refs': ';'.join(f['conn_id'] for f in refs),
            'independent_csv_records': ';'.join(f['source_record'] for f in refs),
            'independent_first_frames': ';'.join(f['first_frame'] for f in refs),
            'missing_feature_fields': ';'.join(k for k in ('orig_bytes_sum', 'duration_sum_seconds', 'orig_pkts_sum')
                                             if features.get(k) is None),
            'ground_truth_label': 'UNKNOWN'}


def merge_configs(http, behavioral):
    config = copy.deepcopy(http)
    config['source_kind'] = 'REAL_CAPTURE_PUBLISHED_ARTIFACT_ADJUDICATION'
    config['rules'] = [r for r in config['rules'] if not r['rule_id'].startswith('BEHAVIORAL_PENDING_')]
    config['rules'] += copy.deepcopy(behavioral['rules'])
    for name, dataset in behavioral['datasets'].items():
        previous = config['datasets'].get(name)
        if previous and (previous['sha256'], previous['scenario']) != (dataset['sha256'], dataset['scenario']):
            raise ValueError('Conflicting dataset identity')
        config['datasets'][name] = {**(previous or {}), **copy.deepcopy(dataset),
                                  'sources': {**(previous or {}).get('sources', {}), **dataset['sources']}}
    if len({r['rule_id'] for r in config['rules']}) != len(config['rules']):
        raise ValueError('Duplicate rule contract')
    return config


def verify_inputs(lock, roots):
    for kind, entries in lock['sources'].items():
        for path, expected in entries.items():
            source = roots[kind] / path
            if (not source.resolve().is_relative_to(roots[kind].resolve())
                    or not source.is_file() or sha(source) != expected['sha256']):
                raise ValueError(f'Locked {kind} source differs: {path}')


def load_engine(path):
    spec = importlib.util.spec_from_file_location('lam_adjudication_evaluator', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def put_source(workspace, relative, candidates, expected=None):
    target = workspace / relative
    if not target.resolve().is_relative_to(workspace.resolve()):
        raise ValueError('Source path outside workspace')
    for candidate in candidates:
        if candidate.is_file() and (expected is None or sha(candidate) == expected):
            target.parent.mkdir(parents=True, exist_ok=True)
            # Copies keep the supplied archive unchanged when future annotations change.
            shutil.copyfile(candidate, target)
            return
    raise ValueError(f'No matching original source: {relative}')


PACKET_REVIEW = 'analysis/network-forensics/detector_validation/alert_packet_validation.csv'


def http_packet_observations(repo, ledger):
    """Bind forensic findings to the exact baseline alert while retaining the source verdict."""
    alerts = {}
    for row in ledger:
        if row['alert_status'] != 'ALERT' or row['detection_unit'] != 'http_transaction':
            continue
        key = (row['scenario'], row['rule_id'], row['source_event_id'])
        if key in alerts:
            raise ValueError(f'Duplicate ledger alert key: {key}')
        alerts[key] = row

    # The scenario review records the observed field separately from its verdict.
    fields = {}
    for scenario in sorted({key[0] for key in alerts}):
        path = (repo / PACKET_REVIEW).parent / scenario / 'alert_packet_validation.csv'
        for item in read_csv(path):
            key = (scenario, item['rule'], item['transaction_id'])
            if item['scenario'] != scenario or key in fields or item['rule_field_present'] not in {'yes', 'no'}:
                raise ValueError(f'Invalid scenario forensic field record: {key}')
            fields[key] = item['rule_field_present']
    observations = []
    for record, packet in enumerate(read_csv(repo / PACKET_REVIEW), 2):
        key = (packet['scenario'], packet['rule'], packet['transaction_id'])
        row = alerts.pop(key, None)
        if row is None:
            raise ValueError(f'Duplicate or unmatched packet review: {key}')
        features = json.loads(row['feature_values'])
        for field in ('src_ip', 'src_port', 'dst_ip', 'dst_port', 'method'):
            if not packet[field] or str(features[field]) != packet[field]:
                raise ValueError(f'Packet metadata mismatch ({field}): {key}')
        if utc(row['timestamp_utc']) != utc(packet['ts_utc']):
            raise ValueError(f'Packet metadata mismatch (timestamp): {key}')
        if fields.get(key) != packet['rule_field_present']:
            raise ValueError(f'Packet metadata mismatch (rule_field_present): {key}')
        if row['packet_validation'] != packet['verdict']:
            raise ValueError(f'Packet metadata mismatch (verdict): {key}')
        observations.append({
            'scenario': key[0], 'rule_id': key[1], 'transaction_id': key[2],
            'event_id': row['event_id'], 'source_record': f'csv_record:{record}',
            'frame': packet['frame'], 'response_frame': packet['response_frame'],
            'tcp_stream': packet['tcp_stream'], 'rule_field_present': packet['rule_field_present'],
            'forensic_verdict': packet['verdict'], 'flow_association': row['flow_association_status'],
            'target_truth': row['ground_truth_label'],
        })
    if alerts:
        raise ValueError('Baseline alert has no forensic review')
    return observations


def run(repo, framework, handoff, decisions_path, lock_path, out, workspace):
    if workspace.exists() or out.exists():
        raise ValueError('Use fresh --out and --workspace; adjudication snapshots are immutable')
    decisions = json.loads(decisions_path.read_text())
    lock = json.loads(lock_path.read_text())
    if sha(decisions_path) != lock['decisions_sha256']:
        raise ValueError('Adjudication decisions changed without an explicit lock revision')
    roots = {'repository': repo, 'framework': framework, 'handoff': handoff}
    verify_inputs(lock, roots)
    e = load_engine(framework / 'scripts/lam_evaluation.py')
    cases = decisions['cases']
    facts = flood_facts((repo / 'evidence/thuong/EVD-027_tshark.txt').read_text(),
        (repo / 'evidence/thuong/EVD-028_tshark.txt').read_text(),
        read_csv(repo / 'analysis/network-forensics/S04/network_connections.csv'),
        (repo / 'analysis/network-forensics/S04/network_overview.md').read_text(),
        (repo / 'analysis/network-forensics/S04/ground_truth_from_readme.md').read_text())
    hconfig = json.loads((framework / 'configs/lam_evaluation.json').read_text())
    bconfig = json.loads((handoff / 'reports/section4/quy/results_v1_1/capture_pr17_config.json').read_text())
    config = merge_configs(hconfig, bconfig)
    rules = {r['rule_id']: r for r in config['rules']}
    if decisions['reviewer'] in {r.get('rule_author') for r in rules.values()}:
        raise ValueError('Adjudication reviewer must differ from rule author')
    cohorts = [c for c in json.loads((framework / 'reports/validation/lam/cohorts.json').read_text())['cohorts']
               if not c['rule_id'].startswith('BEHAVIORAL_PENDING_')]
    cohorts += json.loads((handoff / 'evaluation/capture_cohorts.json').read_text())['cohorts']
    rows = read_csv(framework / 'reports/validation/lam/adjudication_ledger.csv')
    if len(rows) != 426 or any(r['ground_truth_label'] != 'UNKNOWN' for r in rows):
        raise ValueError('Historical review queue changed; rebase the annotation explicitly')
    case_for = {(r['cohort_id'], r['event_id']): http_case(r) for r in rows}
    s04_context = {}
    independent_connections = read_csv(repo / 'analysis/network-forensics/S04/network_connections.csv')
    adapters = {}
    seen, alert_count, input_rows = set(), 0, 0
    with (handoff / 'evaluation/capture_ledger.csv').open(newline='') as stream:
        for row in csv.DictReader(stream):
            input_rows += 1
            key = (row['cohort_id'], row['event_id'])
            if key in seen:
                raise ValueError('Duplicate event in handed-off population')
            seen.add(key)
            alert_count += row['alert_status'] == 'ALERT'
            s04 = row['scenario'] == 'S04'
            exhaustive = s04 and row['rule_id'] in {'RULE-006', 'RULE-007'}
            additional = s04 and row['rule_id'] in {'RULE-004', 'RULE-005', 'RULE-008'}
            if not (exhaustive or additional or row['alert_status'] == 'ALERT'):
                continue
            path = row['source_path']
            if path not in adapters:
                expected = config['datasets'][row['dataset_id']]['sources'].get(path)
                if expected != row['source_sha256'] or sha(handoff / path) != expected:
                    raise ValueError('Adapter source changed before adjudication')
                adapters[path] = read_csv(handoff / path)
            record_index = int(row['source_record'].split(':')[-1]) - 2
            if record_index < 0:
                raise ValueError('Source reference does not identify a data record')
            original = adapters[path][record_index]
            if additional and row['rule_id'] != 'RULE-005' and original['destination'] != FLOOD_IP:
                continue
            positive = supported_flood_unit(original, rules[row['rule_id']], facts)
            if positive:
                cid = 'BEHAVIOR-S04-FLOOD'
                row.update(ground_truth_label='POSITIVE', ground_truth_unit='time_window',
                    independent_verification='CONFIRMED', reviewer=decisions['reviewer'], association_status='direct',
                    evidence_id='EVD-027;EVD-028', frame_ref='command448;fragment449;reassembled451;ack464',
                    flow_ref='S04-UDP8;udp.stream=8;Zeek conn.log record176',
                    verdict=e.verdict('POSITIVE', row['alert_status']))
            elif row['alert_status'] != 'ALERT' and exhaustive:
                context = review_s04_population_unit(original, independent_connections)
                cid = context['case_id']
                s04_context[key] = dict(context, cohort_id=row['cohort_id'], rule_id=row['rule_id'],
                                        event_id=row['event_id'], source_path='analysis/network-forensics/S04/network_connections.csv',
                                        source_sha256=sha(repo / 'analysis/network-forensics/S04/network_connections.csv'))
                if context['independent_flow_refs']:
                    row['flow_ref'] = context['independent_flow_refs'] + ';' + context['independent_csv_records']
                    row['association_status'] = 'direct' if context['alignment'] == 'ALIGNED_START_SET' else 'overlap'
                    row['frame_ref'] = 'published first frames: ' + context['independent_first_frames']
            elif row['rule_id'] == 'RULE-005':
                cid = 'BEHAVIOR-DNS'
            elif s04:
                cid = 'BEHAVIOR-S04-NONALERT'
            elif row['rule_id'] == 'RULE-008':
                cid = 'BEHAVIOR-PROXY'
            elif original['destination'] == '91.220.0.52':
                cid = 'BEHAVIOR-AJAX'
            else:
                cid = 'BEHAVIOR-OTHER'
            rows.append(row)
            case_for[key] = cid
    if input_rows != 96970 or alert_count != 16:
        raise ValueError('Handed-off full capture population differs')
    decisions_rows, truths = [], []
    for row in rows:
        case_id = case_for[row['cohort_id'], row['event_id']]
        case = cases[case_id]
        row['rationale'] = case['rationale']
        context = s04_context.get((row['cohort_id'], row['event_id']))
        if context:
            row['rationale'] += (' Independent flow alignment: ' + context['alignment'] +
                f"; starts={context['independent_starts']}, Zeek records={context['zeek_connections']}; " +
                case['missing'])
        known = row['ground_truth_label'] in {'POSITIVE', 'NEGATIVE'}
        row['reviewer'] = decisions['reviewer']
        if known:
            truths.append({**row, 'review_mode': 'AI-assisted independent published-artifact adjudication',
                           'human_approval': 'NOT_CLAIMED', 'verification_scope': facts['verification_scope']})
        decisions_rows.append({k: row[k] for k in ('cohort_id', 'scenario', 'rule_id', 'event_id', 'detection_unit',
            'alert_status', 'ground_truth_label', 'verdict', 'source_path', 'source_sha256', 'source_record',
            'evidence_id', 'frame_ref', 'flow_ref', 'association_status')} | {
            'case_id': case_id, 'proposed_label': case['proposed_label'], 'assessment': case['assessment'],
            'annotation_status': 'CONFIRMED_ARTIFACT_TRUTH' if known else 'REVIEWED_UNRESOLVED',
            'reviewer': decisions['reviewer']})
    out.mkdir(parents=True)
    observations = http_packet_observations(repo, rows)
    write_csv(out / 'http_packet_observations.csv', observations, list(observations[0]))
    truth_fields = e.LEDGER_FIELDS + ['review_mode', 'human_approval', 'verification_scope']
    write_csv(out / 'independent_truth.csv', truths, truth_fields)
    truth_sha = sha(out / 'independent_truth.csv')
    for row in rows:
        if row['ground_truth_label'] in {'POSITIVE', 'NEGATIVE'}:
            index = next(i for i, r in enumerate(truths, 2) if (r['rule_id'], r['event_id']) == (row['rule_id'], row['event_id']))
            row.update(truth_source_path=REPORT + '/independent_truth.csv', truth_source_sha256=truth_sha,
                       truth_source_record=f'csv_record:{index}')
    write_csv(out / 'adjudication_ledger.csv', rows, e.LEDGER_FIELDS)
    write_csv(out / 'unit_decisions.csv', decisions_rows, list(decisions_rows[0]))
    context_rows = list(s04_context.values())
    if len(context_rows) != 54:
        raise ValueError('Expected independent review of all54 remaining S04 population units')
    write_csv(out / 's04_population_review.csv', context_rows, list(context_rows[0]))
    write_json(out / 'independent_flood_facts.json', facts)
    for cohort in cohorts:
        if cohort['scenario'] != 'S04' or cohort['rule_id'] not in {'RULE-006', 'RULE-007'}:
            continue
        population = [r for r in rows if r['cohort_id'] == cohort['cohort_id']]
        if len(population) != cohort['reported_observed_units']:
            raise ValueError('Independent artifact population is incomplete')
        rid = cohort['rule_id']
        relative = REPORT + f'/populations/S04_{rid}.csv'
        write_csv(out / f'populations/S04_{rid}.csv', population, e.LEDGER_FIELDS)
        manifest = {k: cohort[k] for k in ('scenario', 'dataset_id', 'dataset_sha256', 'split', 'rule_id')}
        manifest.update(schema_version='lam-evaluation-population-v1', complete=True, independent=True,
            independent_verification='CONFIRMED', reviewer=decisions['reviewer'],
            rationale='Exhaustive provided frozen-output population; independent truth only for commanded flood. Not a raw-capture completeness certificate.',
            rule_lock_id=rules[rid]['lock_id'], detection_unit='time_window', direction=rules[rid]['direction'],
            start_timestamp_utc=min(r['timestamp_utc'] for r in population),
            end_timestamp_utc=max(r['end_timestamp_utc'] for r in population), population_size=len(population),
            sources=config['datasets'][cohort['dataset_id']]['sources'],
            events_source_path=relative, events_source_sha256=sha(out / f'populations/S04_{rid}.csv'))
        name = f'populations/S04_{rid}.json'
        write_json(out / name, manifest)
        cohort['population_manifest'] = {'source_path': REPORT + '/' + name, 'source_sha256': sha(out / name)}
        alerts = [r['event_id'] for r in population if r['alert_status'] == 'ALERT']
        if len(alerts) != 1 or any(r['ground_truth_label'] != 'POSITIVE' for r in population if r['event_id'] in alerts):
            raise ValueError('Unadjudicated alert prevents precision coverage certification')
        cohort['alert_universe'] = {'complete': True, 'independent': True, 'reviewer': decisions['reviewer'],
            'rationale': 'All emitted alerts in the provided frozen artifact reviewed against an independent command/ack/flow chain; one alert only.',
            'source_path': REPORT + '/independent_truth.csv', 'source_sha256': truth_sha, 'event_ids': alerts}
    write_json(out / 'config.json', config)
    write_json(out / 'cohorts.json', {'cohorts': cohorts})
    workspace.mkdir(parents=True)
    files = {}
    for dataset in config['datasets'].values():
        files.update(dataset.get('sources', {}))
    for rule in config['rules']:
        files.update(rule.get('sources', {}))
    for path, expected in files.items():
        put_source(workspace, path, [repo / path, handoff / path, framework / path], expected)
    for path in out.rglob('*'):
        if path.is_file():
            put_source(workspace, REPORT + '/' + path.relative_to(out).as_posix(), [path])
    result = e.run(out / 'config.json', out / 'cohorts.json', out / 'adjudication_ledger.csv', workspace, out / 'evaluation')
    # The evaluator's generic report assumes a flat output; adapt only the new
    # report links to this nested layout, keeping the scoring engine unchanged.
    for name in ('final_validation.md', 'case_analysis.md'):
        path = out / 'evaluation' / name
        text = path.read_text()
        for target, replacement in {'adjudication_ledger.csv': '../adjudication_ledger.csv',
                'evaluation_protocol.md': '../../evaluation_protocol.md',
                'dataset_inventory.csv': '../../dataset_inventory.csv',
                'team_progress.md': '../../team_progress.md'}.items():
            text = text.replace('](' + target + ')', '](' + replacement + ')')
        if name == 'final_validation.md':
            note = ('**S04 RULE-006 và RULE-007.** Mỗi rule có 1/1 alert khớp cùng một đợt UDP flood. '
                    'Precision có điều kiện trên artifact development, chờ reviewer xác nhận. '
                    'Section 4 xét originator trong 147.32.0.0/16. Cửa sổ 60 giây chọn kết nối theo '
                    'thời điểm bắt đầu. Volume và tốc độ dùng toàn thời gian sống của kết nối. '
                    '[Frame, flow và hai nhãn](../README.md).')
            text = text.replace('| Cohort | Status |', note + '\n\n| Cohort | Status |', 1)
        path.write_text(text)
    summary = {'annotation_mode': 'AI-assisted independent published-artifact adjudication; human approval not claimed',
        'reviewer': decisions['reviewer'], 'real_cohorts': len(cohorts), 'queued_units': len(rows),
        'confirmed_truth_units': len(truths), 'independent_attack_observations': 1,
        'confirmed_positive_verdicts': dict(Counter(r['verdict'] for r in truths)),
        'annotation_statuses': dict(Counter(r['annotation_status'] for r in decisions_rows)),
        's04_population_review': {'reviewed_units': len(context_rows),
            'alignments': dict(Counter(r['alignment'] for r in context_rows)),
            'context_cases': dict(Counter(r['case_id'] for r in context_rows))},
        'http_packet_reviews': dict(Counter(r['forensic_verdict'] for r in observations)),
        'case_counts': dict(Counter(r['case_id'] for r in decisions_rows)),
        'cohort_statuses': dict(Counter(r['status'] for r in result['metrics'])),
        'confusion_matrices': len(result['matrices']),
        'measured_metrics': [{k: r[k] for k in ('cohort_id', 'precision', 'recall', 'f1', 'fpr', 'tp', 'fp')}
                             for r in result['metrics'] if any(r[k] != 'N/A' for k in ('precision', 'recall', 'f1', 'fpr'))],
        'scope': 'development; precision conditional on provided output artifacts; not full scientific validation',
        'decisions_sha256': sha(decisions_path), 'evidence_lock_sha256': sha(lock_path),
        'script_sha256': sha(Path(__file__)), 'evaluator_sha256': sha(framework / 'scripts/lam_evaluation.py')}
    write_json(out / 'summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo-root', type=Path, default=ROOT)
    parser.add_argument('--framework-root', type=Path, default=ROOT, help='PR17 checkout if not yet merged')
    parser.add_argument('--handoff-root', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True, help='Fresh report directory')
    parser.add_argument('--workspace', type=Path, required=True, help='Fresh independent evaluation workspace')
    parser.add_argument('--decisions', type=Path, default=ROOT / REPORT / 'decisions.json')
    parser.add_argument('--source-lock', type=Path, default=ROOT / REPORT / 'source_lock.json')
    args = parser.parse_args()
    print(json.dumps(run(args.repo_root.resolve(), args.framework_root.resolve(), args.handoff_root.resolve(),
                         args.decisions.resolve(), args.source_lock.resolve(), args.out.resolve(), args.workspace.resolve())))


if __name__ == '__main__':
    main()
