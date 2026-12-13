"""Publish small Section 4 result snapshots from isolated offline runs."""
import argparse
import json
from pathlib import Path
import shutil

from src.detection.behavioral.common import canonical
from src.evaluation.normalize_http_alerts import write_csv

ALERT_FIELDS = ("scenario", "module", "rule_id", "event_id", "alert_id", "source", "destination",
                "destination_port", "protocol", "window_start", "window_end", "reason", "verification_status",
                "feature_values", "evidence_reference")


def alerts(run):
    for source in sorted(run.glob("*/*/units.jsonl")):
        with source.open(encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                if row["alert_id"]:
                    yield {**row, "feature_values": canonical(row["features"]),
                           "evidence_reference": canonical(row["evidence_reference"])}


def chart(real, synthetic, out):
    import matplotlib
    matplotlib.use("Agg")
    matplotlib.rcParams["svg.hashsalt"] = "nt140-section4-v1"
    matplotlib.rcParams["svg.fonttype"] = "none"
    import matplotlib.pyplot as plt

    colors = {"beaconing": "#146F73", "dns_anomaly": "#77589B", "outbound_flow": "#B36B28"}
    labels = {"beaconing": "Beaconing", "dns_anomaly": "DNS anomaly", "outbound_flow": "Outbound flow"}
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), width_ratios=(3, 1.4), layout="constrained", sharey=True)
    width = .23
    for ax, rows, title in zip(axes, (real, synthetic), ("CTU captures", "Synthetic controls")):
        scenarios = list(dict.fromkeys(r["scenario"] for r in rows))
        for i, name in enumerate(labels):
            values = {r["scenario"]: r["alerts"] for r in rows if r["module"] == name}
            for j, scenario in enumerate(scenarios):
                value = values.get(scenario)
                x = j + (i - 1) * width
                ax.bar(x, value or 0, width, color=colors[name], label=labels[name] if j == 0 else None)
                ax.annotate(str(value) if value is not None else "N/A", (x, value or 0),
                            xytext=(0, 4), textcoords="offset points", ha="center", fontsize=9)
        ax.set(title=title, xticks=range(len(scenarios)), xticklabels=scenarios)
        ax.grid(axis="y", alpha=.22)
        ax.set_axisbelow(True)
    maximum = max((row["alerts"] or 0 for row in real + synthetic), default=0)
    axes[0].set(ylabel="Candidate rule hits", ylim=(0, max(2, maximum * 1.2)))
    axes[0].legend(frameon=False, loc="upper left")
    save_chart(fig, out)
    plt.close(fig)

    rows = real + synthetic
    fig, ax = plt.subplots(figsize=(8, 5), layout="constrained")
    for index, row in enumerate(rows):
        if row["no_alert"] is None:
            ax.text(1, index, row["status"], va="center")
            continue
        for key, color, marker, label in (("no_alert", "#146F73", "o", "NO_ALERT"),
                                          ("unknown", "#B36B28", "D", "UNKNOWN")):
            ax.scatter(row[key] + 1, index, color=color, marker=marker, label=label if index == 0 else None)
    ax.set(xscale="log", xlabel="Decisions + 1 (log scale)", yticks=range(len(rows)),
           yticklabels=[f"{row['scenario']} · {labels[row['module']]}" for row in rows])
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=.22)
    ax.legend(frameon=False)
    save_chart(fig, out.with_name("decision_coverage.svg"))
    plt.close(fig)


def save_chart(fig, path):
    fig.savefig(path, metadata={"Date": None})
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(line.rstrip() for line in lines) + "\n", encoding="utf-8")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capture-run", type=Path, required=True)
    p.add_argument("--synthetic-run", type=Path, required=True)
    p.add_argument("--http-run", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    args.out.mkdir(parents=True)
    matrices = []
    for prefix, run in (("capture", args.capture_run), ("synthetic", args.synthetic_run)):
        matrix = run / "execution_matrix.json"
        matrices.append(json.loads(matrix.read_text(encoding="utf-8")))
        for name in ("execution_matrix.json", "execution_matrix.csv", "run_manifest.json"):
            shutil.copyfile(run / name, args.out / f"{prefix}_{name}")
        write_csv(args.out / f"{prefix}_alert_index.csv", ALERT_FIELDS, alerts(run), lineterminator="\n")
    for profile in ("baseline", "experimental"):
        stats = args.http_run / profile / f"cross_scenario_{profile}.csv"
        shutil.copyfile(stats, args.out / f"http_{profile}_regression.csv")
    chart(*matrices, args.out / "candidate_rule_hits.svg")


if __name__ == "__main__":
    main()
