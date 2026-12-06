"""Check sensitive fields cannot escape into rendered evidence."""
import importlib
from pathlib import Path


def evidence_module(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'scripts'))
    return importlib.import_module('review_packet_evidence')


def test_irc_multiline_and_repeated_identifiers_are_masked(monkeypatch):
    ev = evidence_module(monkeypatch)
    text = ('NICK SecretNick12\r\nUSER privateident 0 0 :SecretNick12\r\n'
            ':server 001 SecretNick12 :Welcome SecretNick12\r\n'
            ':operator12!~privateident@host JOIN :#secretchan\r\n'
            ':operator12!~privateident@host PRIVMSG #secretchan :.login secret-password\r\n')
    safe = ev.redact_irc_segment(text)
    for secret in ('SecretNick12', 'privateident', 'operator12', '#secretchan', 'secret-password'):
        assert secret not in safe
    assert 'NICK Secr...[len=12]' in safe
    assert '.login [redacted]' in safe


def test_no_smtp_credential_or_http_query_is_exported(monkeypatch):
    ev = evidence_module(monkeypatch)
    row = {'frame.number': '1', 'smtp.req.command': 'AUTH',
           'smtp.req.parameter': 'PLAIN secret-base64', 'tcp.payload': b'credential'.hex(),
           'http.request.uri': '/login?password=short', 'http.file_data': b'secret-body'.hex()}
    safe = ev.sanitize(row, 'S13')
    assert safe['smtp.req.parameter'] == 'PLAIN [initial-response-redacted]'
    assert safe['http.request.uri'] == '/login?[query-redacted]'
    assert 'tcp.payload' not in safe and 'http.file_data' not in safe
    assert 'secret' not in str(safe)
