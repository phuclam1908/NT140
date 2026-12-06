"""Test cho scripts/comm_graph.py (không cần PCAP/TShark)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import comm_graph as cg  # noqa: E402

INF = {"147.32.84.165"}


def conn(stream, src, dst, port, proto="TCP", ts="2011-08-15T10:15:28.957871Z", end="", pk="10", state="EST_FIN"):
    return dict(stream=stream, src_ip=src, dst_ip=dst, dst_port=port, protocol=proto, ts_utc=ts,
                ts_end_utc=end, packets=pk, tcp_state=state)


GROUPS = [
    dict(id="irc", label="IRC 6667", role="IRC C2", confidence="CONFIRMED",
         match=dict(protocol="TCP", direction="out", dst_port=["6667"], payload_label=["IRC"])),
    dict(id="scan_in", label="Quét vào", role="scan", confidence="INFERRED",
         match=dict(protocol="TCP", direction="in")),
]


def test_matches_checks_every_present_key():
    c = conn("1", "147.32.84.165", "86.65.39.15", "6667")
    m = GROUPS[0]["match"]
    assert cg.matches(m, c, "out", "IRC")
    assert not cg.matches(m, c, "out", "HTTP")          # payload khác
    assert not cg.matches(m, c, "in", "IRC")            # chiều khác
    assert not cg.matches(dict(protocol="UDP"), c, "out", "")
    assert cg.matches({}, c, "out", "")                 # rule rỗng khớp mọi thứ


def test_group_connections_first_match_wins_and_other_bucket():
    conns = [
        conn("1", "147.32.84.165", "86.65.39.15", "6667", end="2011-08-15T10:40:17.570258Z", pk="100"),
        conn("2", "85.190.0.3", "147.32.84.165", "1080", ts="2011-08-15T10:15:29.155630Z", state="REJ"),
        conn("3", "147.32.84.165", "8.8.8.8", "53", proto="UDP", state="-"),
        conn("4", "10.0.0.1", "10.0.0.2", "80"),        # không liên quan máy nhiễm -> bỏ
    ]
    labels = {"1": "IRC", "2": ""}
    out = cg.group_connections(conns, labels, GROUPS, INF)
    ids = [a["g"]["id"] for a in out]
    assert ids == ["irc", "scan_in", "other"]
    irc = out[0]
    assert irc["n"] == 1 and irc["pk"] == 100 and irc["last"] == "2011-08-15T10:40:17.570258Z"
    assert out[1]["st"]["REJ"] == 1 and out[1]["dirs"]["in"] == 1
    assert out[2]["st"] == {}                           # tcp_state "-" không đếm


def test_edge_rows_and_mermaid_styles():
    conns = [conn("1", "147.32.84.165", "86.65.39.15", "6667"),
             conn("2", "85.190.0.3", "147.32.84.165", "1080", state="REJ")]
    edges = cg.edge_rows("S04", cg.group_connections(conns, {"1": "IRC"}, GROUPS, INF))
    assert [e["direction"] for e in edges] == ["out", "in"]
    assert edges[0]["unit"] == "TCP/UDP stream (TShark)" and edges[1]["tcp_states"] == "REJ:1"
    mm = cg.mermaid("S04", INF, edges)
    assert mm.startswith("%% Sinh bởi") and "flowchart LR" in mm
    assert '  H -->|"1 stream · 1 IP · 10:15–10:15 UTC"| N0' in mm      # CONFIRMED: nét liền, H -> nút
    assert '  N1 -.->|' in mm and mm.rstrip().endswith("| H")          # INFERRED, chiều vào: nút -> H


def test_short_time():
    assert cg.short_time("2011-08-15T10:15:28.957871Z") == "10:15"
    assert cg.short_time("") == ""


def test_draw_is_byte_deterministic(tmp_path):
    conns = [conn("1", "147.32.84.165", "86.65.39.15", "6667")]
    edges = cg.edge_rows("S04", cg.group_connections(conns, {"1": "IRC"}, GROUPS, INF))
    digests = []
    for i in range(2):
        png, svg = tmp_path / f"g{i}.png", tmp_path / f"g{i}.svg"
        cg.draw("S04", INF, edges, str(png), str(svg))
        digests.append((hashlib.sha256(png.read_bytes()).hexdigest(), hashlib.sha256(svg.read_bytes()).hexdigest()))
    assert digests[0] == digests[1]
