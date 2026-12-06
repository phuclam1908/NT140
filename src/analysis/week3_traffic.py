"""Describe Zeek connection records and selected application events across captures."""
import argparse
from datetime import datetime
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
from statistics import mean, median, pstdev

from src.evaluation.normalize_http_alerts import read_csv, read_json_lines, write_csv

STAT_NAMES = ("mean", "median", "std_population", "cv")
TIMING_FIELDS = ["scenario", "unit", "source", "destination", "port", "protocol", "http_host", "path",
                 "events", "observations_per_hour", "positive_intervals", "zero_intervals",
                 *[f"iat_{name}" for name in STAT_NAMES]]


def stats(values, prefix):
    if not values:
        return {}
    avg, std = mean(values), pstdev(values)
    return {f"{prefix}_{name}": round(value, 6) if value is not None else ""
            for name, value in zip(STAT_NAMES, (avg, median(values), std, std / avg if avg else None))}


def timing_row(sid, unit, key, events, hours):
    stamps = sorted(events)
    intervals = [b - a for a, b in zip(stamps, stamps[1:])]
    positive = [v for v in intervals if v > 0]
    return dict(zip(TIMING_FIELDS[2:8], key)) | {
        "scenario": sid, "unit": unit, "events": len(stamps),
        "observations_per_hour": round(len(stamps) / hours, 6),
        "positive_intervals": len(positive), "zero_intervals": len(intervals) - len(positive),
        **stats(positive, "iat"),
    }


SUCCESS = {"SUCCESS_WITH_ALERTS", "SUCCESS_NO_ALERTS"}


def read_run(path):
    manifest = path / "run_manifest.json"
    return json.loads(manifest.read_text())["scenarios"] if manifest.is_file() else None


def analyze(repo, sid, scenario, run_out, provenance=None):
    logs = repo / (provenance or {}).get("zeek_dir", scenario["zeek_dir"])
    http_status = (provenance or {}).get("result", {}).get("status", "UNVERIFIED")
    row = {"scenario": sid, "http_status": http_status}
    if provenance and http_status not in SUCCESS | {"NOT_APPLICABLE"}:
        return row | {"status": http_status}, [], []
    metadata_path = logs / "capture_info.txt"
    if not metadata_path.is_file() and logs == repo / scenario["zeek_dir"]:
        metadata_path = repo / scenario["out"] / "metadata.txt"
    if not metadata_path.is_file() or not (logs / "conn.log").is_file():
        return row | {"status": "INPUT_MISSING"}, [], []
    source = metadata_path.relative_to(repo) if metadata_path.is_relative_to(repo) else metadata_path
    row["metadata_source"] = str(source)
    try:
        duration = float(next(line.split(":", 1)[1].split()[0]
                              for line in metadata_path.read_text().splitlines()
                              if line.startswith(("Duration (s):", "Capture duration:"))))
    except (StopIteration, ValueError, IndexError):
        duration = 0
    if not math.isfinite(duration) or duration <= 0:
        return row | {"status": "INVALID_CAPTURE_DURATION"}, [], []
    hours = duration / 3600
    row.update(duration_seconds=duration, capture_scope="infected-VM interface" if
               logs == repo / scenario["zeek_dir"] else "custom Zeek input")
    conns, dists, groups, durations = {}, Counter(), defaultdict(list), []
    outgoing = incoming = orig_known = resp_known = failed = misses = 0
    infected = set((provenance or {}).get("hosts", scenario["infected"]))
    for _, conn in read_json_lines(logs / "conn.log"):
        uid, src, dst = (conn[k] for k in ("uid", "id.orig_h", "id.resp_h"))
        conns[uid] = conn
        src_is_bot, dst_is_bot = src in infected, dst in infected
        direction = ("both" if src_is_bot and dst_is_bot else "outbound" if src_is_bot
                     else "inbound" if dst_is_bot else "other")
        proto, state, port = (conn.get(k, "") for k in ("proto", "conn_state", "id.resp_p"))
        for dim, value in (("protocol", proto), ("service", conn.get("service", "unidentified")),
                           ("destination_port", f"{proto}/{port}"), ("connection_state", state)):
            dists[direction, dim, value] += 1
        if src_is_bot != dst_is_bot:
            sent, received = ("orig_bytes", "resp_bytes") if src_is_bot else ("resp_bytes", "orig_bytes")
            outgoing += conn.get(sent, 0)
            incoming += conn.get(received, 0)
            orig_known += sent in conn
            resp_known += received in conn
            misses += conn.get("missed_bytes", 0)
        if src_is_bot:
            if "duration" in conn:
                durations.append(conn["duration"])
            if proto == "tcp" and state in {"S0", "REJ", "RSTOS0", "SH"}:
                failed += 1
            dists[direction, "destination_endpoint", f"{dst}:{port}/{proto}"] += 1
            groups["zeek_connection_start", (src, dst, port, proto, "", "")].append(conn["ts"])
    dns = logs / "dns.log"
    dns_rows = dns_src = dns_queries = dns_nxdomain = 0
    if dns.is_file():
        for _, event in read_json_lines(dns):
            dns_rows += 1
            dns_queries += bool(event.get("query"))
            dns_nxdomain += event.get("rcode_name") == "NXDOMAIN"
            dns_src += event.get("id.orig_h") in infected
    irc = logs / "irc.log"
    irc_rows = sum(1 for _ in read_json_lines(irc)) if irc.is_file() else None
    http = logs / "http.log"
    http_all = sum(1 for _ in read_json_lines(http)) if http.is_file() else None
    matrix = run_out / sid / "http_transaction_alert_matrix.csv"
    http_rows = read_csv(matrix) if matrix.is_file() else None
    if http_rows is not None:
        for tx in http_rows:
            key = tuple(tx[k] for k in ("src_ip", "dst_ip", "dst_port", "proto", "http_host", "uri_path"))
            groups["zeek_http_transaction", key].append(datetime.fromisoformat(tx["http_ts_utc"]).timestamp())
        if http_status == "NOT_APPLICABLE" and http_all is None:
            http_all = 0  # The runner verified absence before writing the empty matrix.
    distr = [{"scenario": sid, "direction": d, "dimension": dim, "value": v, "records": n}
             for (d, dim, v), n in dists.most_common()]
    timing = [timing_row(sid, unit, key, events, hours)
              for (unit, key), events in groups.items() if len(events) >= 4]
    return row | {
        "status": "OBSERVED", "zeek_connections": len(conns),
        "zeek_connections_per_hour": round(len(conns) / hours, 6),
        "http_all": http_all, "http_infected_origin": len(http_rows) if http_rows is not None else None,
        "http_infected_origin_per_hour": round(len(http_rows) / hours, 6) if http_rows is not None and http_status != "NOT_APPLICABLE" else None,
        "dns_records": dns_rows if dns.is_file() else None, "dns_records_with_query": dns_queries if dns.is_file() else None,
        "dns_origin_infected": dns_src if dns.is_file() else None, "dns_nxdomain": dns_nxdomain if dns.is_file() else None,
        "outbound_payload_bytes": outgoing, "inbound_payload_bytes": incoming,
        "outbound_bytes_observed_records": orig_known, "inbound_bytes_observed_records": resp_known,
        "outbound_inbound_ratio": round(outgoing / incoming, 6) if incoming else None,
        "irc_log_records": irc_rows, "missed_bytes": misses, "failed_like_outbound_tcp_records": failed,
        "outbound_records_with_duration": len(durations), **stats(durations, "duration"),
    }, distr, timing


def compare_versions(baseline, experimental, before_run, after_run):
    fields = ["scenario", "rule", "baseline_status", "experimental_status", "baseline_hits",
              "experimental_hits", "added", "removed"]
    deltas = []
    for sid in before_run.keys() & after_run.keys():
        left, right = before_run[sid], after_run[sid]
        states = [run["result"]["status"] for run in (left, right)]
        comparable = all(state in SUCCESS for state in states)
        if comparable:
            def inputs(run):
                return (run["hosts"], {Path(item["path"]).name: item["sha256"]
                                       for item in run["zeek_inputs"]
                                       if Path(item["path"]).name in {"conn.log", "http.log", "files.log"}})
            if inputs(left) != inputs(right):
                raise ValueError(f"{sid}: comparison requires the same Zeek input hashes and origin cohort")
            before, after = [read_csv(root / sid / "http_alerts_long.csv") for root in (baseline, experimental)]
        for rule in ("T1571", "T1071.001", "T1105", "ANY"):
            row = dict(zip(fields, (sid, rule, *states)))
            if comparable:
                a, b = ({r["transaction_id"] for r in alerts if rule in (r["rule"], "ANY")}
                        for alerts in (before, after))
                row.update(baseline_hits=len(a), experimental_hits=len(b), added=len(b - a), removed=len(a - b))
            deltas.append(row)
    deltas.sort(key=lambda row: list(before_run).index(row["scenario"]))
    write_csv(experimental / "before_after.csv", fields, deltas, lineterminator="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--run", type=Path, default=Path("reports/week3/quy/generated/baseline"))
    parser.add_argument("--experimental-run", type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    run = repo / args.run
    run_data = read_run(run)
    if args.experimental_run:
        experimental = repo / args.experimental_run
        experimental_data = read_run(experimental)
        if run_data is None or experimental_data is None:
            parser.error("Both run manifests are required for version comparison")
        compare_versions(run, experimental, run_data, experimental_data)
    scenarios = json.loads((repo / "configs/scenarios.json").read_text())["scenarios"]
    traffic, distribution, timing = [], [], []
    for sid in scenarios if run_data is None else run_data:
        row, dists, events = analyze(repo, sid, scenarios[sid], run, (run_data or {}).get(sid))
        traffic.append(row)
        distribution.extend(dists)
        timing.extend(events)
    fields = ["scenario", "duration_seconds", "capture_scope", "metadata_source", "status", "http_status",
              "zeek_connections", "zeek_connections_per_hour", "http_all", "http_infected_origin",
              "http_infected_origin_per_hour", "dns_records", "dns_records_with_query", "dns_origin_infected",
              "dns_nxdomain", "outbound_payload_bytes", "inbound_payload_bytes",
              "outbound_bytes_observed_records", "inbound_bytes_observed_records", "outbound_inbound_ratio",
              "irc_log_records", "missed_bytes", "failed_like_outbound_tcp_records", "outbound_records_with_duration",
              *[f"duration_{name}" for name in STAT_NAMES]]
    write_csv(run / "traffic_comparison.csv", fields, traffic, lineterminator="\n")
    write_csv(run / "connection_distributions.csv", ["scenario", "direction", "dimension", "value", "records"], distribution, lineterminator="\n")
    write_csv(run / "beaconing_comparison.csv", TIMING_FIELDS, timing, lineterminator="\n")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), layout="constrained")
    for ax, field, title in zip(axes, ("zeek_connections_per_hour", "http_infected_origin_per_hour"),
                                ("Zeek connection records per hour", "Infected-origin HTTP transactions per hour")):
        for i, row in enumerate(traffic):
            val = row.get(field)
            if val is not None:
                ax.bar(i, val, color="#236977")
            label = f"{val:,.1f}" if val is not None else "N/A"
            if field == "http_infected_origin_per_hour" and row["http_status"] == "NOT_APPLICABLE":
                label = "N/A\n(NOT_APPLICABLE)"
            ax.annotate(label, (i, val or 0),
                        xytext=(0, 4), textcoords="offset points", ha="center")
        ax.set(xticks=range(len(traffic)), xticklabels=[r["scenario"] for r in traffic], title=title)
        ax.margins(y=.2)
    fig.savefig(run / "traffic_rates.png", dpi=160)
    plt.close(fig)

    probes = [(r["scenario"], f'{r["destination"]}:{r["port"]}', r["path"], r["iat_cv"])
              for r in timing if r["unit"] == "zeek_http_transaction"
              and r["path"] in {"/sn.php", "/ajax.php"}
              and "iat_cv" in r and r["iat_cv"] != ""]
    if probes:
        labels = [f"{sid} {dst} {path}" for sid, dst, path, _ in probes]
        fig, ax = plt.subplots(figsize=(9, 3.6), layout="constrained")
        ax.barh(labels, [cv for *_, cv in probes], color="#236977")
        ax.set(xlabel="Positive inter-arrival time CV (population)", title="Timing dispersion of selected HTTP groups")
        fig.savefig(run / "selected_http_timing.png", dpi=160)
        plt.close(fig)


if __name__ == "__main__":
    main()
