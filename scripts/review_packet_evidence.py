#!/usr/bin/env python3
"""Recheck EVD-026..047 against local PCAPs and render redacted TShark evidence.

These are rendered extractions, NOT Wireshark GUI screenshots. No objects or full
payloads are exported. Only allowlisted fields and redacted IRC/SMTP are written.
Run: python scripts/review_packet_evidence.py
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import textwrap
from decimal import Decimal

import forensics_extract as fx
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
SPECS = {
    'S04': {
        26: ('IRC registration and JOIN', {19: 1, 34: 1, 253: 1, 261: 1}),
        27: ('IRC operator commands', {290: 1, 294: 1, 354: 1, 361: 1, 371: 1, 448: 1}),
        28: ('UDP flood: command, first fragment, and flood-end log', {448: 1, 449: None, 451: None, 464: 1, 256169: None, 256476: 82}),
        29: ('TCP flood commands failed; zero TCP to target', {354: 1, 355: 1, 371: 1, 372: 1, 256494: 82, 256503: 82}),
        30: ('IRC timeout and reconnect', {107926: 1, 107927: 1, 256187: 82}),
        31: ('Inbound proxy probes', {37: None, 256205: None}),
    },
    'S13': {
        32: ('SOCKS5 CONNECT then SMTP SYN', {2600: 145, 2607: 155}),
        33: ('SMTP AUTH success and MAIL RCPT DATA', {2635: 155, 2655: 155, 2660: 155, 2668: 155, 2702: 155, 22772: 1543}),
        34: ('HTTP CB2 on port 6667 then SYN', {1670: 88, 1673: 88, 1904: 91}),
        35: ('ajax.php POST and large response', {709: 33, 946: 46, 1331: 46}),
        36: ('JPEG URI and raw HTTP MZ body', {5972: 271, 7468: 271, 205936: 16536, 206163: 16536}),
        37: ('Repeated SYN and rejection', {6515: 293, 6527: 293, 440623: 75870}),
        38: ('Linux User-Agent', {140911: 10819}),
        39: ('Inbound HTTP inside SOCKS5 and proxy probe', {5551: 246, 205371: 16510}),
        40: ('DNS answers and TTL; no family/fast-flux attribution', {8: None, 10: None}),
    },
    'S01': {
        41: ('nocomcom DNS TTL then SYN', {195: None, 213: None, 214: 4, 691: None, 692: 13}),
        42: ('nucleardiscover cached TTL', {261: None, 4116: None}),
        43: ('finalcortex DNS and SYN', {1866: None, 1867: 65}),
        44: ('Reverse SOCKS5 CONNECT and SMTP SYN', {2303: 89, 3216: 89, 3222: 141}),
        45: ('Port 2012 HTTP PE', {171: 3, 251: 3, 60845: 3265, 60954: 3265}),
        46: ('Endpoint examples by payload; totals in deliverables_summary.json', {2303: 89, 2294: 88, 166: 3, 77439: None}),
        47: ('Old DNS answer then HTTP after TTL expiry', {117: None, 60606: 3253, 60613: 3253, 60643: 3253}),
    },
}
FIELDS = ['frame.number', 'frame.time_epoch', 'frame.time_relative', 'ip.src', 'ip.dst',
          'tcp.stream', 'udp.stream', 'tcp.srcport', 'tcp.dstport', 'tcp.flags',
          'ip.flags.mf', 'ip.frag_offset', 'dns.qry.name', 'dns.a', 'dns.resp.ttl',
          'http.request.method', 'http.request.uri', 'http.host', 'http.user_agent',
          'http.response.code', 'http.content_type', 'http.content_length', 'http.file_data',
          'smtp.req.command', 'smtp.req.parameter', 'smtp.response.code', 'tcp.payload']


def query(ts, pcap, flt, fields, decode=()):
    cmd = [ts, '-r', str(pcap), '-n', *decode, '-Y', flt, '-T', 'fields',
           '-E', 'occurrence=f', '-E', 'separator=\t']
    for f in fields:
        cmd.extend(['-e', f])
    result = subprocess.run(cmd, capture_output=True, encoding='utf-8', timeout=300)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return [dict(zip(fields, line.split('\t'))) for line in result.stdout.splitlines()]


def redact_irc_segment(text):
    """Redact each IRC line and repeated nick/ident occurrences in trailing text."""
    identities = set()
    for line in text.splitlines():
        for pattern in (r'^(?:NICK|USER|USERHOST|MODE) (\S+)',
                        r'^:\S+ \d{3} (\S+)', r'^:([^\s!@]+)!', r'^:[^!]+!([^@]+)@'):
            match = re.search(pattern, line)
            if match:
                identities.add(match[1])
    safe = '\n'.join(fx.redact_irc(line) for line in text.splitlines())
    for token in sorted(identities, key=len, reverse=True):
        if len(token) > 4:
            safe = re.sub(re.escape(token), lambda _: fx.mask_token(token), safe, flags=re.I)
    return safe


def sanitize(row, sid):
    out = {k: v for k, v in row.items() if v and k not in ('tcp.payload', 'http.file_data', 'smtp.req.parameter')}
    if 'http.request.uri' in out:
        # Queries can contain credentials/session identifiers even when short.
        uri = out['http.request.uri']
        out['http.request.uri'] = uri.split('?')[0] + ('?[query-redacted]' if '?' in uri else '')
    if row.get('smtp.req.command'):
        out['smtp.req.parameter'] = fx.redact_smtp(row['smtp.req.command'], row.get('smtp.req.parameter', ''))
    raw = bytes.fromhex(row.get('tcp.payload', '').replace(':', ''))
    if sid == 'S04' and raw and (row.get('tcp.srcport') == '6667' or row.get('tcp.dstport') == '6667'):
        # No unredacted payload or hex survives this step.
        out['IRC (redacted)'] = redact_irc_segment(raw.decode('latin1'))
    if raw.startswith(b'\x05\x01\x00'):
        out['SOCKS5 raw prefix (max 24 bytes)'] = raw[:24].hex(' ')
    data = bytes.fromhex(row.get('http.file_data', '').replace(':', ''))
    if data.startswith(b'MZ'):
        out['HTTP body prefix'] = data[:8].hex(' ')
        out['HTTP body bytes'] = str(len(data))
        out['HTTP body SHA256'] = hashlib.sha256(data).hexdigest()
    if data.startswith(b'CB2='):
        out['HTTP body CB2'] = data.decode('ascii').strip()
    if row['frame.number'] == '7468' and sid == 'S13':
        end = raw.find(b'\r\n\r\n')
        assert raw.startswith(b'HTTP/1.') and end >= 0 and raw[end + 4:end + 6] == b'MZ'
        out['Raw HTTP header (allowlisted lines)'] = '\n'.join(
            l for l in raw[:end].decode('latin1').split('\r\n')
            if l.startswith(('HTTP/', 'Content-Type:', 'Content-Length:')))
        out['MZ offset in tcp.payload (not Ethernet frame)'] = str(end + 4)
        out['Raw body prefix'] = raw[end + 4:end + 12].hex(' ')
    return out


def render(lines, target):
    font = ImageFont.truetype('C:/Windows/Fonts/consola.ttf', 18)
    wrapped = []
    for line in lines:
        wrapped.extend(textwrap.wrap(line, 118, replace_whitespace=False) or [''])
    canvas = Image.new('RGB', (1360, 50 + len(wrapped) * 25), '#f7f9fc')
    draw = ImageDraw.Draw(canvas)
    for i, line in enumerate(wrapped):
        draw.text((20, 20 + i * 25), line, font=font, fill='#182538')
    canvas.save(target)


def main():
    os.chdir(ROOT)
    cfg = json.loads((ROOT / 'configs/scenarios.json').read_text(encoding='utf-8'))['scenarios']
    ts = str(Path(os.environ.get('TSHARK', 'C:/Program Files/Wireshark/tshark.exe')))
    outdir = ROOT / 'evidence/thuong'
    outdir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for sid, specs in SPECS.items():
        scenario = cfg[sid]
        pcap = ROOT / 'datasets' / scenario['slug'] / 'pcap' / scenario['pcap_file']
        with pcap.open('rb') as source:
            sha = hashlib.file_digest(source, 'sha256').hexdigest()
        assert sha == scenario['pcap_sha256'], f'{sid}: PCAP hash mismatch'
        decode = [] if sid == 'S04' else ['-d', 'tcp.port==6667,http', '-d', 'tcp.port==88,http', '-d', 'tcp.port==2012,http']
        frames = sorted({n for _, expected in specs.values() for n in expected})
        flt = 'frame.number in {' + ', '.join(map(str, frames)) + '}'
        packets = {int(r['frame.number']): r for r in query(ts, pcap, flt, FIELDS, decode)}
        if sid == 'S04':
            assert Decimal(packets[449]['frame.time_epoch']) - Decimal(packets[448]['frame.time_epoch']) == Decimal('0.001666')
            assert b'.udpflood' in bytes.fromhex(packets[448]['tcp.payload'])
        if sid == 'S13':
            assert packets[2655]['smtp.response.code'] == '235'
            assert bytes.fromhex(packets[1673]['http.file_data']).startswith(b'CB2=212.117.171.138:65500')
            assert packets[1331]['http.content_length'] == '249254'
            assert 'Linux' in packets[140911]['http.user_agent']
        if sid == 'S01':
            assert packets[213]['dns.a'] == '195.88.191.59' and packets[213]['dns.resp.ttl'] == '600'
            for n in (251, 60954):
                data = bytes.fromhex(packets[n]['http.file_data'])
                assert data.startswith(b'MZ') and len(data) == 55808
        for evd, (title, expected) in specs.items():
            selected = 'frame.number in {' + ', '.join(map(str, expected)) + '}'
            lines = [f'EVD-{evd:03d} | {sid} | {title}',
                     'TShark packet evidence: rendered extraction, NOT a Wireshark GUI screenshot.',
                     f'PCAP: {pcap.name}', f'SHA256: {sha}', f'Filter: {selected}',
                     'Decode As: ' + (' '.join(decode) or 'default'),
                     'Redaction: queries hidden; IRC identities/login masked; SMTP AUTH values omitted.', '']
            for n, stream in expected.items():
                assert n in packets, f'EVD-{evd}: missing frame {n}'
                if stream is not None:
                    assert packets[n].get('tcp.stream') == str(stream), f'EVD-{evd}: stream mismatch frame {n}'
                for k, v in sanitize(packets[n], sid).items():
                    lines.extend(f'{k}: {part}' for part in v.splitlines())
                lines.append('')
            if evd == 29:
                count_filter = 'ip.dst==147.32.96.69 && tcp'
                count = len(query(ts, pcap, count_filter, ['frame.number']))
                assert count == 0
                lines.append(f'Whole-capture filter: {count_filter} => {count} frames')
            if evd in (42, 43, 47):
                host = {42: 'w.nucleardiscover.com', 43: 'finalcortex.com', 47: 'ii.ebatmoyhuy.com'}[evd]
                dns_filter = f'dns.qry.name=="{host}"'
                dns = query(ts, pcap, dns_filter, ['frame.number', 'frame.time_epoch', 'dns.flags.response', 'dns.a', 'dns.resp.ttl'])
                lines.append(f'Whole-capture DNS filter: {dns_filter} => {len(dns)} frames')
                lines.extend(' | '.join(f'{k}={v}' for k, v in r.items() if v) for r in dns)
            stem = f'EVD-{evd:03d}_tshark'
            text = '\n'.join(lines) + '\n'
            (outdir / (stem + '.txt')).write_text(text, encoding='utf-8', newline='\n')
            render(lines, outdir / (stem + '.png'))
            manifest.append(dict(evidence_id=f'EVD-{evd:03d}', scenario=sid, pcap=pcap.name,
                                 pcap_sha256=sha, filter=selected, frames=expected,
                                 decode_as=decode, image=stem + '.png', text=stem + '.txt',
                                 source='redacted TShark extraction; not GUI screenshot'))
        print(f'{sid}: verified {len(specs)} evidence IDs against original PCAP', flush=True)
    manifest.sort(key=lambda r: r['evidence_id'])
    (outdir / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
