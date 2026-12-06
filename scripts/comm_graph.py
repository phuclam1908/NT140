#!/usr/bin/env python3
"""Vẽ communication graph của máy nhiễm cho một scenario (Mermaid + PNG/SVG bằng matplotlib).

    python scripts/comm_graph.py --scenario S04

Đầu vào (đều do forensics_extract.py sinh): <out>/network_connections.csv, <out>/stream_payload_labels.csv.gz.
Nhóm vai trò: configs/comm_graph_roles.json (mỗi connection vào nhóm ĐẦU TIÊN khớp, còn lại gộp 'Khác').
Đầu ra trong <out>/: communication_graph.mmd, communication_graph.png, communication_graph.svg,
communication_graph_edges.csv (số liệu trên từng cạnh).

Đơn vị đếm: 1 connection = 1 TCP stream hoặc 1 UDP stream của TShark (KHÔNG phải Zeek connection, không
phải packet). Cạnh nét liền = vai trò CONFIRMED bằng payload; nét đứt = INFERRED. Không cần mmdc.
"""
import argparse
import collections
import csv
import gzip
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EDGE_HEADER = ["scenario", "group_id", "label", "role", "confidence", "direction", "connections", "remote_ips",
               "packets", "first_utc", "last_utc", "tcp_states", "unit"]


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def matches(m: dict, c: dict, direction: str, plabel: str) -> bool:
    if "protocol" in m and c["protocol"] != m["protocol"]:
        return False
    if "direction" in m and direction != m["direction"]:
        return False
    for key in ("dst_port", "dst_ip", "src_ip"):
        if key in m and c[key] not in m[key]:
            return False
    if "payload_label" in m and plabel not in m["payload_label"]:
        return False
    return True


def group_connections(conns, labels, groups, infected):
    agg = collections.OrderedDict((g["id"], dict(g=g, n=0, ips=set(), pk=0, first="", last="",
                                                 st=collections.Counter(), dirs=collections.Counter()))
                                  for g in groups)
    other = dict(g=dict(id="other", label="Khác", role="không phân loại", confidence="INFERRED"), n=0, ips=set(),
                 pk=0, first="", last="", st=collections.Counter(), dirs=collections.Counter())
    for c in conns:
        if c["src_ip"] in infected:
            direction, remote = "out", c["dst_ip"]
        elif c["dst_ip"] in infected:
            direction, remote = "in", c["src_ip"]
        else:
            continue
        plabel = labels.get(c["stream"], "") if c["protocol"] == "TCP" else ""
        a = next((agg[g["id"]] for g in groups if matches(g["match"], c, direction, plabel)), other)
        a["n"] += 1
        a["ips"].add(remote)
        a["pk"] += int(c["packets"] or 0)
        a["first"] = min(a["first"] or c["ts_utc"], c["ts_utc"])
        a["last"] = max(a["last"], c["ts_end_utc"] or c["ts_utc"])
        if c["tcp_state"] and c["tcp_state"] != "-":
            a["st"][c["tcp_state"]] += 1
        a["dirs"][direction] += 1
    return [a for a in list(agg.values()) + [other] if a["n"]]


def edge_rows(sid, groups):
    out = []
    for a in groups:
        g = a["g"]
        out.append(dict(scenario=sid, group_id=g["id"], label=g["label"], role=g["role"], confidence=g["confidence"],
                        direction=a["dirs"].most_common(1)[0][0], connections=a["n"], remote_ips=len(a["ips"]),
                        packets=a["pk"], first_utc=a["first"], last_utc=a["last"],
                        tcp_states=" ".join(f"{k}:{v}" for k, v in a["st"].most_common()),
                        unit="TCP/UDP stream (TShark)"))
    return out


def short_time(ts: str) -> str:
    return ts[11:16] if len(ts) >= 16 else ts


def mermaid(sid, infected, edges) -> str:
    lines = ["%% Sinh bởi scripts/comm_graph.py — đơn vị: TCP/UDP stream (TShark). Nét đứt = INFERRED.",
             "flowchart LR", f'  H["Máy nhiễm {", ".join(sorted(infected))}<br/>{sid}"]']
    for i, e in enumerate(edges):
        node = f"N{i}"
        lines.append(f'  {node}["{e["label"]}<br/><i>{e["role"]}</i>"]')
        text = f'{e["connections"]} stream · {e["remote_ips"]} IP · {short_time(e["first_utc"])}–{short_time(e["last_utc"])} UTC'
        arrow = "-->" if e["confidence"] == "CONFIRMED" else "-.->"
        a, b = ("H", node) if e["direction"] == "out" else (node, "H")
        lines.append(f'  {a} {arrow}|"{text}"| {b}')
    return "\n".join(lines) + "\n"


def draw(sid, infected, edges, png, svg):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch
    matplotlib.rcParams["svg.hashsalt"] = "nt140"      # ID trong SVG cố định -> output tái lập từng byte

    n = len(edges)
    h = max(4.0, 0.62 * n + 1.4)
    fig, ax = plt.subplots(figsize=(13, h))
    ax.set_xlim(0, 13)
    ax.set_ylim(0, h)
    ax.axis("off")
    hx, hy = 1.6, h / 2
    ax.add_patch(FancyBboxPatch((hx - 1.35, hy - 0.45), 2.7, 0.9, boxstyle="round,pad=0.05",
                                fc="#fde2e1", ec="#b42318", lw=1.6))
    ax.text(hx, hy + 0.12, "Máy nhiễm", ha="center", va="center", fontsize=10, weight="bold")
    ax.text(hx, hy - 0.18, ", ".join(sorted(infected)), ha="center", va="center", fontsize=9)
    top = h - 0.7
    step = (h - 1.4) / max(n - 1, 1) if n > 1 else 0
    for i, e in enumerate(edges):
        y = top - i * step if n > 1 else hy
        confirmed = e["confidence"] == "CONFIRMED"
        ax.add_patch(FancyBboxPatch((8.1, y - 0.24), 4.75, 0.48, boxstyle="round,pad=0.03",
                                    fc="#e8f1fb" if confirmed else "#f2f4f7",
                                    ec="#1f4e8c" if confirmed else "#667085", lw=1.1,
                                    ls="-" if confirmed else "--"))
        ax.text(8.2, y + 0.07, e["label"][:62], fontsize=7.6, va="center")
        ax.text(8.2, y - 0.13, f'{e["role"][:58]} [{e["confidence"]}]', fontsize=6.8, va="center",
                style="italic", color="#344054")
        start, end = ((hx + 1.4, hy), (5.6, y)) if e["direction"] == "out" else ((5.6, y), (hx + 1.4, hy))
        ax.annotate("", xy=end, xytext=start,
                    arrowprops=dict(arrowstyle="-|>", lw=1.0 + min(e["connections"], 60000) ** 0.25 / 4,
                                    color="#1f4e8c" if confirmed else "#667085",
                                    ls="-" if confirmed else (0, (4, 3)), shrinkA=2, shrinkB=2))
        arrow_dir = "→" if e["direction"] == "out" else "←"
        ax.text(7.95, y, f'{arrow_dir} {e["connections"]} stream · {e["remote_ips"]} IP · '
                         f'{short_time(e["first_utc"])}–{short_time(e["last_utc"])}', fontsize=6.6, ha="right",
                va="center", bbox=dict(fc="white", ec="none", pad=0.8))
    ax.set_title(f"{sid} — communication graph của máy nhiễm (đơn vị: TCP/UDP stream TShark; "
                 f"nét đứt = INFERRED)", fontsize=10)
    fig.tight_layout()
    fig.savefig(png, dpi=130, metadata={"Software": None})
    fig.savefig(svg, metadata={"Date": None})
    plt.close(fig)


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--config", default=os.path.join(REPO_ROOT, "configs", "scenarios.json"))
    ap.add_argument("--roles", default=os.path.join(REPO_ROOT, "configs", "comm_graph_roles.json"))
    a = ap.parse_args(argv)
    cfg = load_json(a.config)["scenarios"][a.scenario]
    groups = load_json(a.roles)[a.scenario]
    out = os.path.join(REPO_ROOT, cfg["out"])
    infected = set(cfg["infected"])
    conn_path = os.path.join(out, "network_connections.csv")
    if not os.path.isfile(conn_path) and os.path.isfile(conn_path + ".gz"):   # output > 5 MB đã nén
        conn_path += ".gz"
    opener = gzip.open if conn_path.endswith(".gz") else open
    with opener(conn_path, "rt", encoding="utf-8") as f:
        conns = list(csv.DictReader(f))
    with gzip.open(os.path.join(out, "stream_payload_labels.csv.gz"), "rt", encoding="utf-8") as f:
        labels = {r["stream"]: r["payload_label"] for r in csv.DictReader(f)}
    edges = edge_rows(a.scenario, group_connections(conns, labels, groups, infected))
    with open(os.path.join(out, "communication_graph_edges.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, EDGE_HEADER, lineterminator="\n")
        w.writeheader()
        w.writerows(edges)
    with open(os.path.join(out, "communication_graph.mmd"), "w", encoding="utf-8", newline="\n") as f:
        f.write(mermaid(a.scenario, infected, edges))
    draw(a.scenario, infected, edges, os.path.join(out, "communication_graph.png"),
         os.path.join(out, "communication_graph.svg"))
    for e in edges:
        print(f'{e["group_id"]:16} {e["direction"]:3} {e["connections"]:6} stream {e["remote_ips"]:5} IP '
              f'{e["packets"]:7} pk {e["first_utc"]} → {e["last_utc"]} [{e["confidence"]}] {e["tcp_states"][:60]}')
    return 0


if __name__ == "__main__":
    sys.exit(main())
