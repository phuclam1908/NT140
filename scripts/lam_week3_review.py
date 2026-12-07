#!/usr/bin/env python3
"""Audit Lam's Week 3 cross-scenario deliverables without assigning TP/FP or Virut attribution."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

if __package__:
    from .lam_review_provenance import catalog_collisions, input_name, locked_bytes
    from .prepare_lam_week3_iocs import build as build_iocs
else:
    from lam_review_provenance import catalog_collisions, input_name, locked_bytes
    from prepare_lam_week3_iocs import build as build_iocs

INTEGRATION_COMMIT = "19bef66b31fba72bf0c4dac941a3d9aebba88428"
ROOT = Path(__file__).resolve().parents[1]
RULES = ("T1571", "T1071.001", "T1105")
S01_DNS_DOMAINS = {
    "w.nucleardiscover.com",
    "nocomcom.com",
    "finalcortex.com",
    "mewgost.com",
    "88.perfectexe.com",
    "hn.yigeyuming.com",
    "ii.ebatmoyhuy.com",
    "shabi.coolnuff.com",
}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict[str, str]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def dump_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def lf_sha256(path: Path) -> tuple[int, str]:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return len(data), hashlib.sha256(data).hexdigest()


def parse_r2_results(text: str) -> dict[str, dict[str, int]]:
    """Read the reported R2-v2 table; do not substitute hard-coded outcomes."""
    def count(cell: str) -> int:
        cell = cell.strip().strip("*")
        if not re.fullmatch(r"\d+(?:[.,]\d{3})*", cell):
            raise ValueError(f"Invalid R2 reported count: {cell}")
        return int(cell.replace(".", "").replace(",", ""))

    results = {}
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        sid = cells[0].strip("*")
        if sid not in {"S01", "S13"}:
            continue
        if len(cells) != 8 or sid in results:
            raise ValueError(f"Invalid or duplicate R2 results row: {sid}")
        unique = cells[7].split("→")
        if len(unique) != 2:
            raise ValueError(f"Missing R2 unique-alert comparison: {sid}")
        results[sid] = dict(zip(
            ("http_transactions", "baseline_hits", "experimental_96fbf8a_hits", "r2_v2_hits",
             "unique_baseline", "unique_v2"),
            [*(count(cell) for cell in cells[1:5]), *(count(cell) for cell in unique)],
        ))
    if set(results) != {"S01", "S13"}:
        raise ValueError("R2 results must contain exactly S01 and S13")
    return results


def build_pe_overlap(s01_pe: list[dict[str, str]], s13_pe: list[dict[str, str]]) -> list[dict[str, str]]:
    by_hash: dict[str, dict[str, object]] = {}
    for sid, rows in (("S01", s01_pe), ("S13", s13_pe)):
        for row in rows:
            sha = row["body_sha256"]
            entry = by_hash.setdefault(
                sha,
                {"s01_count": 0, "s13_count": 0, "hosts": set(), "uris": set()},
            )
            entry["s01_count" if sid == "S01" else "s13_count"] += 1
            entry["hosts"].add(row["host"])
            entry["uris"].add(row["uri"].split("?", 1)[0])
    result = []
    for sha in sorted(by_hash):
        item = by_hash[sha]
        in_s01 = item["s01_count"] > 0
        in_s13 = item["s13_count"] > 0
        shared = in_s01 and in_s13
        hosts = sorted(item["hosts"])
        if "down.360safe.com" in hosts:
            note = "Adjudication pending (possible benign software installer /inst.exe)"
        elif shared:
            note = "Observed in both S01 and S13; shared payload does not confirm family/operator"
        elif in_s01:
            note = "S01-only reported MZ body; execution unconfirmed"
        else:
            note = "S13-only reported MZ body; execution unconfirmed"
        result.append(
            {
                "body_sha256": sha,
                "in_s01": "yes" if in_s01 else "no",
                "in_s13": "yes" if in_s13 else "no",
                "shared": "yes" if shared else "no",
                "s01_responses": str(item["s01_count"]),
                "s13_responses": str(item["s13_count"]),
                "hosts": ";".join(hosts),
                "uris": ";".join(sorted(item["uris"])),
                "adjudication_note": note,
            }
        )
    return result


def build_matrix_3x3(
    metric_audit: list[dict[str, str]],
    s01_val: dict,
    s13_val: dict,
    s13_matrix: list[dict[str, str]],
    r2_results: dict[str, dict[str, int]],
) -> list[dict[str, str]]:
    audit_index = {(r["scenario"], r["rule"]): r for r in metric_audit}
    for sid, result in r2_results.items():
        audit = audit_index[(sid, "T1071.001")]
        for key, field in (("http_transactions", "http_transactions"), ("baseline_hits", "baseline_hits"),
                           ("experimental_96fbf8a_hits", "experimental_hits")):
            if result[key] != int(audit[field]):
                raise ValueError(f"R2 source disagrees with metric audit for {sid}: {key}")
    val_by_scen = {"S01": s01_val["by_rule"], "S13": s13_val["by_rule"]}
    s13_counts = {
        "T1571": str(sum(r["t1571"] == "1" for r in s13_matrix)),
        "T1071.001": str(sum(r["t1071_001"] == "1" for r in s13_matrix)),
        "T1105": str(sum(r["t1105"] == "1" for r in s13_matrix)),
    }
    rows = []
    for scenario in ("S01", "S04", "S13"):
        for rule in RULES:
            a = audit_index[(scenario, rule)]
            if scenario == "S13" and a["baseline_hits"] != s13_counts[rule]:
                raise ValueError(f"S13 baseline mismatch for {rule}")
            v = val_by_scen.get(scenario, {}).get(rule)
            pkt_supported = str(v["packet-supported"]) if v else "N/A"
            pkt_cannot_verify = str(v["cannot-verify"]) if v else "N/A"
            pkt_fp = str(v["FP"]) if v else "N/A"
            rows.append(
                {
                    "scenario": scenario,
                    "rule": rule,
                    "applicability": a["applicability"],
                    "http_transactions": a["http_transactions"],
                    "baseline_hits": a["baseline_hits"],
                    "experimental_96fbf8a_hits": a["experimental_hits"],
                    "r2_v2_experimental_hits": str(r2_results[scenario]["r2_v2_hits"])
                    if scenario != "S04" and rule == "T1071.001" else a["baseline_hits"],
                    "packet_supported": pkt_supported,
                    "packet_cannot_verify": pkt_cannot_verify,
                    "packet_heuristic_fp": pkt_fp,
                    "ground_truth_status": a["ground_truth_status"],
                    "confirmed_normal_http_controls": a["confirmed_normal_http_controls"],
                    "precision": "N/A",
                    "recall": "N/A",
                    "f1": "N/A",
                    "fpr": "N/A",
                    "blocking_reason": a["audit_notes"],
                }
            )
    return rows


def check_markdown_docs(
    report_root: Path,
    repo_root: Path,
    known_findings: set[str],
    known_evidence: set[str],
) -> tuple[bool, dict[str, object]]:
    mds = sorted(report_root.glob("*.md"))
    link_re = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
    broken_links = []
    virut_claims = []
    bad_ids = []
    for md in mds:
        text = md.read_text(encoding="utf-8")
        for m in link_re.finditer(text):
            target = m.group(2)
            if target.startswith(("http://", "https://")):
                continue
            rel_target = target.split("#", 1)[0]
            resolved = (md.parent / rel_target).resolve()
            # Resolve relative to report_root and also repo_root when running standalone.
            if not resolved.exists():
                try:
                    sub = resolved.relative_to(ROOT.resolve())
                    alt = (repo_root / sub).resolve()
                    if not alt.exists():
                        broken_links.append(f"{md.name} -> {target}")
                except ValueError:
                    broken_links.append(f"{md.name} -> {target}")
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.search(r"S13\s*/\s*Virut|S13\s*\(\s*Virut", line, re.I):
                virut_claims.append(f"{md.name}:{lineno}")
        for chain in re.findall(r"\bEVD-(\d{3}(?:/\d{3})*)\b", text):
            for num in chain.split("/"):
                evd_id = "EVD-" + num
                if evd_id not in known_evidence:
                    bad_ids.append(f"{md.name}: {evd_id}")
        for fnd_id in re.findall(r"\b(?:FND|CAND|NOTE)-\d{3}\b", text):
            if fnd_id not in known_findings:
                bad_ids.append(f"{md.name}: {fnd_id}")
    passed = len(mds) >= 3 and not (broken_links or virut_claims or bad_ids)
    return passed, {
        "markdown_files": len(mds),
        "broken_links": broken_links,
        "virut_claims": virut_claims,
        "unknown_ids": sorted(set(bad_ids)),
    }


def review(repo_root: Path, report_root: Path, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    lock_path = report_root / "source_lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if lock["integration_commit"] != INTEGRATION_COMMIT:
        raise ValueError("Source lock integration_commit mismatch")

    pinned_bytes: dict[str, bytes] = {}
    upstream_entries = []
    for rel, expected in lock["upstream_blobs"].items():
        path = repo_root / rel
        data = locked_bytes(path, expected, "git_blob_sha")
        pinned_bytes[rel] = data
        upstream_entries.append(
            {
                "hash_basis": "source-lock",
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        )

    scenarios_cfg = json.loads(pinned_bytes["configs/scenarios.json"].decode("utf-8"))["scenarios"]
    manifest_rows = read_csv(repo_root / "datasets/dataset_manifest.csv")
    finding_registry = read_csv(report_root / "finding_registry.csv")
    finding_aliases = read_csv(report_root / "finding_aliases.csv")
    evidence_registry = read_csv(report_root / "evidence_registry.csv")
    ioc_all = read_csv(report_root / "ioc_report_all.csv")
    ioc_log = read_csv(report_root / "ioc_review_log.csv")
    thuong_proposed = read_csv(repo_root / "reports/week2/thuong/ioc_proposed_s01.csv")
    s01_pe = read_csv(repo_root / "analysis/network-forensics/S01/http_pe_responses.csv")
    s13_pe = read_csv(repo_root / "analysis/network-forensics/S13/http_pe_responses.csv")
    s13_matrix = read_csv(
        repo_root / "analysis/network-forensics/detector_validation/S13/detector_outputs_S13/http_transaction_alert_matrix.csv"
    )
    s01_val = json.loads(pinned_bytes["analysis/network-forensics/detector_validation/S01/detector_validation_summary.json"].decode("utf-8"))
    s13_val = json.loads(pinned_bytes["analysis/network-forensics/detector_validation/S13/detector_validation_summary.json"].decode("utf-8"))
    metric_audit = read_csv(repo_root / "reports/week3/quy/independent_audit/metric_audit.csv")
    r2_results = parse_r2_results(pinned_bytes["reports/week3/quy/r2_v2_notes.md"].decode("utf-8-sig"))

    checks: list[dict[str, str]] = []

    def check(case_id: str, description: str, expected: object, actual: object, source: str) -> None:
        passed = expected == actual
        checks.append(
            {
                "case_id": case_id,
                "description": description,
                "expected": json.dumps(expected, ensure_ascii=False, sort_keys=True),
                "actual": json.dumps(actual, ensure_ascii=False, sort_keys=True),
                "status": "PASS_ARTIFACT" if passed else "FAIL",
                "source": source,
            }
        )

    manifest_map = {r["scenario"]: r for r in manifest_rows}
    check(
        "SCEN-01",
        "Official S01/S04/S13 config and dataset manifest agree; S13 family unconfirmed",
        True,
        set(manifest_map) == {"S01", "S04", "S13"}
        and scenarios_cfg["S13"]["botnet"] == "Unconfirmed"
        and all(
            scenarios_cfg[s]["capture"] == manifest_map[s]["capture"]
            and scenarios_cfg[s]["pcap_file"] == manifest_map[s]["file"]
            and scenarios_cfg[s]["pcap_sha256"] == manifest_map[s]["sha256"]
            for s in ("S01", "S04", "S13")
        ),
        "configs/scenarios.json + datasets/dataset_manifest.csv",
    )

    known_findings = {r["canonical_id"] for r in finding_registry}
    known_evidence = {r["canonical_id"] for r in evidence_registry}
    check(
        "ID-FND",
        "Unique canonical finding/candidate/note IDs include FND-001..014, CAND-001..004, NOTE-001..004",
        True,
        len(finding_registry) == len(known_findings)
        and {f"FND-{i:03d}" for i in range(1, 15)} <= known_findings
        and {f"CAND-{i:03d}" for i in range(1, 5)} <= known_findings
        and {f"NOTE-{i:03d}" for i in range(1, 5)} <= known_findings,
        "finding_registry.csv",
    )
    check(
        "ID-EVD",
        "Unique canonical evidence IDs cover EVD-001..059 excluding retired EVD-005",
        True,
        len(evidence_registry) == len(known_evidence)
        and "EVD-005" not in known_evidence
        and ({f"EVD-{i:03d}" for i in range(1, 60)} - {"EVD-005"}) <= known_evidence,
        "evidence_registry.csv",
    )
    check(
        "ALIAS-FND",
        "Unique (source_namespace, legacy_id) aliases resolve to known canonical IDs",
        True,
        len(finding_aliases) == len({(r["source_namespace"], r["legacy_id"]) for r in finding_aliases})
        and all(r["canonical_id"] in known_findings for r in finding_aliases),
        "finding_aliases.csv",
    )
    fnd_to_evd = {r["canonical_id"]: set(r["evidence_ids"].split(";")) for r in finding_registry}
    evd_to_fnd = {r["canonical_id"]: set(r["finding_ids"].split(";")) for r in evidence_registry}
    sym_ok = (
        all(eid in evd_to_fnd and fid in evd_to_fnd[eid] for fid, es in fnd_to_evd.items() for eid in es)
        and all(fid in fnd_to_evd and eid in fnd_to_evd[fid] for eid, fs in evd_to_fnd.items() for fid in fs)
    )
    check("ID-LINKS", "Finding/evidence bidirectional references are symmetric and complete", True, sym_ok, "finding_registry.csv + evidence_registry.csv")

    catalogs = [repo_root / f"analysis/network-forensics/{sid}/packet_evidence.md" for sid in ("S01", "S04", "S13")]
    alloc_rows = [r for r in evidence_registry if int(r["canonical_id"][4:]) >= 48]
    coll = catalog_collisions(alloc_rows, [], catalogs)
    upstream_by_id: dict[str, set[str]] = defaultdict(set)
    for cat in catalogs:
        sid = cat.parent.name
        txt = cat.read_text(encoding="utf-8-sig")
        for evd_id in set(re.findall(r"^\|\s*(EVD-\d{3})\s*\|", txt, re.M)) | set(re.findall(r"^##\s+(EVD-\d{3})\b", txt, re.M)):
            upstream_by_id[evd_id].add(sid)
    shared_catalog_ok = all(
        upstream_by_id.get(r["canonical_id"]) == {r["scenario_id"]}
        for r in evidence_registry
        if 6 <= int(r["canonical_id"][4:]) <= 47
    )
    check(
        "ID-CATALOG",
        "Week 3 EVD allocations (EVD-048..059) do not collide and EVD-006..047 match S01/S04/S13 catalogs",
        [[], [], True],
        [coll["conflicts"], coll["duplicate_catalog_ids"], shared_catalog_ok],
        "S01/S04/S13 packet_evidence.md",
    )

    pe_overlap = build_pe_overlap(s01_pe, s13_pe)
    shared_pe_count = sum(r["shared"] == "yes" for r in pe_overlap)
    s13_only_pe_count = sum(r["in_s01"] == "no" and r["in_s13"] == "yes" for r in pe_overlap)
    check(
        "PE-OVERLAP",
        "S01 (16/12) vs S13 (18/12) PE hashes yield 19 unique, 5 shared, 7 S13-only",
        [16, 18, 19, 5, 7],
        [len(s01_pe), len(s13_pe), len(pe_overlap), shared_pe_count, s13_only_pe_count],
        "S01/http_pe_responses.csv + S13/http_pe_responses.csv",
    )

    s13_6667 = [r for r in s13_matrix if r["dst_port"] == "6667"]
    check(
        "S13-CB2",
        "S13 matrix has 2586 tx, 44 port-6667 rows across 25 IPs, 87/45/20 rule hits, 112 alerted tx",
        [2586, 44, 25, 87, 45, 20, 112],
        [
            len(s13_matrix),
            len(s13_6667),
            len({r["dst_ip"] for r in s13_6667}),
            sum(r["t1571"] == "1" for r in s13_matrix),
            sum(r["t1071_001"] == "1" for r in s13_matrix),
            sum(r["t1105"] == "1" for r in s13_matrix),
            sum(r["t1571"] == "1" or r["t1071_001"] == "1" or r["t1105"] == "1" for r in s13_matrix),
        ],
        "S13/detector_outputs_S13/http_transaction_alert_matrix.csv",
    )

    check(
        "PKT-VAL",
        "Packet validation summaries agree (S01: 68/69/0; S13: 126/26/0)",
        [[137, 68, 69, 0], [152, 126, 26, 0]],
        [
            [
                s01_val["alerts"],
                sum(v["packet-supported"] for v in s01_val["by_rule"].values()),
                sum(v["cannot-verify"] for v in s01_val["by_rule"].values()),
                sum(v["FP"] for v in s01_val["by_rule"].values()),
            ],
            [
                s13_val["alerts"],
                sum(v["packet-supported"] for v in s13_val["by_rule"].values()),
                sum(v["cannot-verify"] for v in s13_val["by_rule"].values()),
                sum(v["FP"] for v in s13_val["by_rule"].values()),
            ],
        ],
        "detector_validation_summary.json",
    )

    check(
        "IOC-IDS",
        "Week 3 IOC IDs unique and Week 2 IOC-001..058 preserved",
        True,
        len(ioc_all) == len({r["ioc_id"] for r in ioc_all}) == len({(r["ioc_type"], r["ioc_value"]) for r in ioc_all})
        and {f"IOC-{i:03d}" for i in range(1, 59)} <= {r["ioc_id"] for r in ioc_all},
        "ioc_report_all.csv",
    )
    check(
        "IOC-LINKS",
        "All IOC finding and evidence references resolve in canonical registries",
        True,
        all(
            set(r["related_finding_id"].split(";")) <= known_findings
            and set(r["related_evidence_id"].split(";")) <= known_evidence
            for r in ioc_all
        ),
        "ioc_report_all.csv",
    )
    s04_freenode = [r for r in ioc_all if r["ioc_value"] in ("86.65.39.15:6667", "82.96.64.4:6667")]
    vendor_rows = [
        r
        for r in ioc_all
        if r["ioc_value"] in ("down.360safe.com", "122.228.199.134", "115.239.230.39", "e00411558cfbc33288e7aea05b7c2b49d5bf30cfe358ec7ce10ee9b0fc4d2c26")
    ]
    check(
        "IOC-EXCLUSIONS",
        "nomcom.com and S04 victim 147.32.96.69 excluded; freenode Contextual; 360safe pending adjudication",
        True,
        all("nomcom.com" not in r["ioc_value"] and "147.32.96.69" not in r["ioc_value"] for r in ioc_all)
        and any(r["proposed_value"] == "147.32.96.69:161" and r["decision"] == "REJECTED_INTERNAL_VICTIM" for r in ioc_log)
        and len(s04_freenode) == 2
        and all(r["confidence"] == "Contextual" for r in s04_freenode)
        and len(vendor_rows) == 4
        and all(r["maliciousness_status"] == "adjudication_pending_possible_benign_installer" for r in vendor_rows),
        "ioc_report_all.csv + ioc_review_log.csv",
    )
    pre_domains = {r["ioc_value"] for r in ioc_all if r["ioc_type"] == "Domain" and r["dns_preresolution_status"].startswith("pre-resolved;")}
    check(
        "IOC-DNS",
        "All 8 S01 domains carry DNS pre-resolution status",
        True,
        S01_DNS_DOMAINS == pre_domains,
        "ioc_report_all.csv + dns_preresolution.csv",
    )
    prop_log = {(r["proposed_type"], r["proposed_value"]) for r in ioc_log if r["source_batch"] == "thuong_w2_proposed_s01"}
    prop_src = {(r["ioc_type"], r["ioc_value"]) for r in thuong_proposed}
    check(
        "IOC-PROPOSED-75",
        "All 75 Thuong S01 IOC proposals accounted for in ioc_review_log.csv",
        [75, True],
        [len(thuong_proposed), prop_log == prop_src],
        "ioc_proposed_s01.csv + ioc_review_log.csv",
    )

    expected_iocs, expected_log = build_iocs(repo_root, report_root, write_output=False)
    check(
        "IOC-CONTENT",
        "IOC values, ports, scenario provenance and review decisions reproduce from locked inputs",
        True,
        ioc_all == expected_iocs and ioc_log == expected_log,
        "ioc_report_all.csv + ioc_review_log.csv + source_lock.json",
    )

    matrix_3x3 = build_matrix_3x3(metric_audit, s01_val, s13_val, s13_matrix, r2_results)
    check(
        "METRICS-3X3",
        "3x3 matrix has 9 rows matching baseline/R2-v2/packet-val and all metrics N/A",
        [9, True],
        [
            len(matrix_3x3),
            all(r[m] == "N/A" for r in matrix_3x3 for m in ("precision", "recall", "f1", "fpr")),
        ],
        "detection_matrix_3x3.csv",
    )
    check(
        "ARTIFACT-SNAPSHOT",
        "Committed detection matrix and PE overlap match regenerated source-derived tables",
        True,
        read_csv(report_root / "artifacts/detection_matrix_3x3.csv") == matrix_3x3
        and read_csv(report_root / "artifacts/cross_scenario_pe_overlap.csv") == pe_overlap,
        "artifacts/detection_matrix_3x3.csv + artifacts/cross_scenario_pe_overlap.csv",
    )

    doc_ok, doc_details = check_markdown_docs(report_root, repo_root, known_findings, known_evidence)
    check("DOC-NAMING", "Week 3 markdown links, S13 Botnet-54 naming, and ID references are valid", True, doc_ok, json.dumps(doc_details, ensure_ascii=False))

    write_csv(out / "detection_matrix_3x3.csv", matrix_3x3, list(matrix_3x3[0]))
    write_csv(out / "cross_scenario_pe_overlap.csv", pe_overlap, list(pe_overlap[0]))
    write_csv(out / "review_checks.csv", checks, ["case_id", "description", "expected", "actual", "status", "source"])

    local_inputs = [
        Path(__file__),
        ROOT / "scripts/lam_review_provenance.py",
        ROOT / "scripts/prepare_lam_week3_iocs.py",
        lock_path,
        report_root / "finding_registry.csv",
        report_root / "finding_aliases.csv",
        report_root / "evidence_registry.csv",
        report_root / "ioc_report_all.csv",
        report_root / "ioc_review_log.csv",
    ]
    manifest = list(upstream_entries)
    for path in local_inputs:
        size, sha = lf_sha256(path)
        manifest.append(
            {
                "hash_basis": "lf-normalized-utf8",
                "path": input_name(path, ROOT, report_root, repo_root, None, set()),
                "sha256": sha,
                "size_bytes": size,
            }
        )
    manifest.sort(key=lambda item: item["path"])

    scenario_summary = {}
    for sid in ("S01", "S04", "S13"):
        selected = [r for r in matrix_3x3 if r["scenario"] == sid]
        scenario_summary[sid] = {"http_transactions": int(selected[0]["http_transactions"])}
        if sid == "S04":
            scenario_summary[sid]["applicability"] = selected[0]["applicability"]
        else:
            scenario_summary[sid].update(
                baseline_hits={r["rule"]: int(r["baseline_hits"]) for r in selected},
                r2_v2_hits=r2_results[sid]["r2_v2_hits"],
                unique_alerted_tx=r2_results[sid]["unique_baseline"],
            )
    summary = {
        "integration_commit": INTEGRATION_COMMIT,
        "scenarios": scenario_summary,
        "packet_validation": {
            "S01": {"alerts": 137, "packet_supported": 68, "cannot_verify": 69, "heuristic_fp": 0},
            "S13": {"alerts": 152, "packet_supported": 126, "cannot_verify": 26, "heuristic_fp": 0},
        },
        "pe_overlap": {"unique_hashes": len(pe_overlap), "shared": shared_pe_count, "s01_only": len(pe_overlap) - shared_pe_count - s13_only_pe_count, "s13_only": s13_only_pe_count},
        "ioc_totals": {"total": len(ioc_all), "by_scenarios_observed": dict(sorted(Counter(r["scenarios_observed"] for r in ioc_all).items())), "review_log_entries": len(ioc_log)},
        "metrics_status": "DOCUMENTED_NA: S01 lacks transaction adjudication & benign controls; S04 NOT_APPLICABLE (0 HTTP); S13 lacks full Argus, benign controls & /inst.exe verdict",
        "artifact_checks": dict(Counter(c["status"] for c in checks)),
    }
    dump_json(out / "review_summary.json", summary)
    dump_json(
        out / "input_manifest.json",
        {
            "hash_policy": "Pinned git_blob_sha for dev@19bef66 upstream inputs; CRLF-to-LF normalization for Lam scripts and registries",
            "integration_commit": INTEGRATION_COMMIT,
            "inputs": manifest,
        },
    )
    failed = [c["case_id"] for c in checks if c["status"] == "FAIL"]
    print(json.dumps({"artifact_checks": summary["artifact_checks"], "output": str(out), "failed": failed}, ensure_ascii=False))
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--report-root", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()
    report_root = (args.report_root or (ROOT / "reports/week3/lam")).resolve()
    out = (args.out or (report_root / "generated")).resolve()
    return review(repo_root, report_root, out)


if __name__ == "__main__":
    raise SystemExit(main())
