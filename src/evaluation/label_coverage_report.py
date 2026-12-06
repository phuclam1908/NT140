from pathlib import Path

BASE = Path("reports/week2/quy")
SOURCE = BASE / "generated/label_audit_for_lam.csv"
OUTPUT = BASE / "generated/label_coverage_summary.csv"
REPORT = BASE / "label_coverage_report.md"

rules = ["t1571", "t1071_001", "t1105"]

def summarize_alignment(rows, output):
    """Summarize direct and overlap associations by original flow label."""
    from collections import defaultdict
    import csv

    groups = defaultdict(list)
    for row in rows:
        groups[(row["match_status"], row["argus_label_for_review"])].append(row)
    fields = ["match_status", "argus_label_for_review", "transactions", "argus_rows", "any_alert", *rules]
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        for (status, label), group in sorted(groups.items()):
            writer.writerow({
                "match_status": status, "argus_label_for_review": label,
                "transactions": len(group),
                "argus_rows": len({row["argus_row_number"] for row in group if row["argus_row_number"] != ""}),
                "any_alert": sum(any(int(row[rule]) for rule in rules) for row in group),
                **{rule: sum(int(row[rule]) for row in group) for rule in rules},
            })


def main():
    # Support both direct script and python -m invocation.
    if __package__ in (None, ""):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from src.week3_cli import add_paths, paths

    import argparse
    import csv

    parser = argparse.ArgumentParser(description="Summarize HTTP alert coverage by flow association")
    add_paths(parser)
    parser.add_argument("--input", type=Path, help="Argus alignment review CSV")
    args = parser.parse_args()
    repo, _, out, hosts = paths(parser, args, explicit_input=args.input is not None)
    if args.input or args.scenario != "S01" or args.outdir or args.source_ip:
        source = repo / args.input if args.input else out / "http_argus_alignment_review.csv"
        with source.open(newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            required = {"transaction_id", "src_ip", "match_status", "argus_label_for_review", "argus_row_number", *rules}
            if required - set(reader.fieldnames or []):
                parser.error("Input lacks required Argus alignment fields")
            rows = [row for row in reader if not args.source_ip or row["src_ip"] in hosts]
        if len({row["transaction_id"] for row in rows}) != len(rows):
            parser.error("Duplicate transaction IDs")
        if any(row[rule] not in {"0", "1"} for row in rows for rule in rules):
            parser.error("Invalid binary alert flag")
        summarize_alignment(rows, out / "label_coverage_summary.csv")
        return

    import pandas as pd

    df = pd.read_csv(repo / SOURCE)

    required = [
        "transaction_id", "label_family", "match_status", *rules
    ]

    missing = set(required) - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns: {missing}")

    if not df["transaction_id"].is_unique:
        raise ValueError("Duplicate HTTP transaction IDs detected")

    for rule in rules:
        df[rule] = (
            pd.to_numeric(df[rule], errors="raise")
            .astype(int)
        )
        if not df[rule].isin([0, 1]).all():
            raise ValueError(f"Invalid binary flags: {rule}")

    df["any_alert"] = df[rules].any(axis=1).astype(int)

    cohorts = {
        "ALL_PROVISIONAL": df,
        "DIRECT_ONLY": df[
            df["match_status"] == "direct_unique_start"
        ],
    }

    rows = []

    for cohort_name, cohort in cohorts.items():
        for family, group in cohort.groupby("label_family"):
            total = len(group)
            alerted = int(group["any_alert"].sum())

            rows.append({
                "cohort": cohort_name,
                "label_family": family,
                "total": total,
                "any_alert": alerted,
                "t1571": int(group["t1571"].sum()),
                "t1071_001": int(group["t1071_001"].sum()),
                "t1105": int(group["t1105"].sum()),
                "coverage_pct": round(100 * alerted / total, 2),
            })

    summary = pd.DataFrame(rows, columns=["cohort", "label_family", "total", "any_alert", *rules, "coverage_pct"])
    summary = summary.sort_values(
        ["cohort", "label_family"]
    )

    (repo / OUTPUT).parent.mkdir(parents=True, exist_ok=True)
    summary.to_csv(repo / OUTPUT, index=False)

    print("\n=== LABEL-SPECIFIC ALERT COVERAGE ===")
    print(summary.to_string(index=False))

    print("\n=== ALIGNMENT GATES ===")
    print(df["match_status"].value_counts().to_string())

    print("\n=== ALERTED TRANSACTIONS ===")
    print("Total:", int(df["any_alert"].sum()))
    print(
        "Direct:",
        int(df.loc[
            df["match_status"] == "direct_unique_start",
            "any_alert"
        ].sum())
    )
    print(
        "Overlap:",
        int(df.loc[
            df["match_status"] == "overlap_association_only",
            "any_alert"
        ].sum())
    )

    lines = [
        "# NT140 Week 2 - Label Coverage Report",
        "",
        "## Scope",
        "",
        f"- HTTP transactions: {len(df)}",
        "- Dataset: CTU-13 Scenario 1 (Neris)",
        "- Evaluation unit: HTTP transaction",
        "- Labels: provisional CTU-13 Argus alignment",
        "",
        "## Label-specific alert coverage",
        "",
        "| Cohort | Label family | Total | Any alert | T1571 | T1071.001 | T1105 | Coverage (%) |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]

    for row in summary.itertuples(index=False):
        lines.append(
            f"| {row.cohort} | {row.label_family} | "
            f"{row.total} | {row.any_alert} | "
            f"{row.t1571} | {row.t1071_001} | "
            f"{row.t1105} | {row.coverage_pct:.2f} |"
        )

    lines.extend([
        "",
        "## Evaluation limitations",
        "",
        "- Coverage is descriptive, not Precision or FPR.",
        "- Overlap associations are excluded in DIRECT_ONLY.",
        "- From-Botnet does not imply every HTTP event is C2.",
        "- HTTP-Ad/WEB labels are not verified benign negatives.",
        "- Scenario 1 was used during rule development.",
        "- Independent benign and hold-out evaluations are pending.",
        "- TP/FP/TN/FN are intentionally not assigned.",
    ])

    (repo / REPORT).write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"\nSaved CSV: {OUTPUT}")
    print(f"Saved report: {REPORT}")


if __name__ == "__main__":
    main()
