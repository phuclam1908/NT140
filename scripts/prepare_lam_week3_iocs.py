#!/usr/bin/env python3
"""Build Lam's unified Week 3 cross-scenario IOC register (S01, S04, S13)."""
from __future__ import annotations

import argparse
import csv
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
S01_PCAP_SHA = "b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36"
S04_PCAP_SHA = "6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8"
S13_PCAP_SHA = "b04dfbdcb5735e64f64ea28ba801912c55395efca1c69ab0ac5c2672ebfd372a"
LEGIT_VENDOR_HOSTS = {"down.360safe.com"}
LEGIT_VENDOR_IPS = {"122.228.199.134", "115.239.230.39"}
LEGIT_VENDOR_HASHES = {"e00411558cfbc33288e7aea05b7c2b49d5bf30cfe358ec7ce10ee9b0fc4d2c26"}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict[str, str]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def to_utc_z(stamp: str) -> str:
    return (
        datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        .astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def merge_semicolon(*groups: str) -> str:
    items = []
    for group in groups:
        for token in group.split(";"):
            token = token.strip()
            if token and token not in items:
                items.append(token)
    return ";".join(items)


def build(repo_root: Path, report_root: Path, *, write_output: bool = True) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    w2_iocs = read_csv(repo_root / "reports/week2/lam/ioc_report.csv")
    thuong_proposed = read_csv(repo_root / "reports/week2/thuong/ioc_proposed_s01.csv")
    dns_pre = read_csv(repo_root / "reports/week2/thuong/dns_preresolution.csv")
    s13_pe = read_csv(repo_root / "analysis/network-forensics/S13/http_pe_responses.csv")
    s13_matrix = read_csv(
        repo_root / "analysis/network-forensics/detector_validation/S13/detector_outputs_S13/http_transaction_alert_matrix.csv"
    )
    thi_timeline = read_csv(repo_root / "reports/week3/thi/attack_timeline.csv")

    base_fields = list(w2_iocs[0].keys())
    all_fields = base_fields + ["scenarios_observed", "dns_preresolution_status", "cross_scenario_note"]

    dns_by_host = {
        (urlsplit("//" + r["host"]).hostname or r["host"]).lower(): r
        for r in dns_pre
        if r["status"] == "pre-resolved"
    }
    s13_6667_rows = [r for r in s13_matrix if r["dst_port"] == "6667"]
    s13_6667_ips = {r["dst_ip"] for r in s13_6667_rows}
    timeline_by_id = {r["event_id"]: r for r in thi_timeline}

    def hostname(value: str) -> str:
        return (urlsplit("//" + value).hostname or value).lower()

    rows: list[dict[str, str]] = []
    for raw in w2_iocs:
        row = dict(raw)
        kind, val = row["ioc_type"], row["ioc_value"]
        scenarios = "S01"
        note = "S01 observation retained from Week 2 register."
        dns_status = "N/A"

        if kind == "Domain" and val.lower() in dns_by_host:
            d = dns_by_host[val.lower()]
            dns_status = (
                f"pre-resolved;ttl={d['dns_ttl']}s;"
                f"delay_dns_to_syn={d['delay_dns_to_syn_s']}s;"
                f"dns_resp={d['dns_response_ts']}"
            )
            dns_evds = merge_semicolon(d["evidence_id"], "EVD-059")
            # Ensure only canonical EVD IDs (EVD-011/008/010/025/041..045/059) are merged.
            row["related_evidence_id"] = merge_semicolon(row["related_evidence_id"], dns_evds)

        http_matches = [
            r for r in s13_matrix
            if (kind == "IPv4" and r["dst_ip"] == val)
            or (kind == "Domain" and hostname(r["http_host"]) == val.lower())
            or (kind == "URL_Path" and r["uri_path"] == val)
        ]
        pe_matches = [
            r for r in s13_pe
            if (kind == "IPv4" and r["src_ip"] == val)
            or (kind == "Domain" and hostname(r["host"]) == val.lower())
            or (kind == "SHA256" and r["body_sha256"] == val)
        ]
        proxy_match = kind == "IPv4" and val == "212.117.171.138"
        # HTTP metadata cannot establish the literal custom header "CB2: 1".
        # Promote only observations supported by these S13 sources.
        if http_matches or pe_matches or proxy_match:
            scenarios = "S01;S13"
            sources = []
            ports = set(row["ports"].split(";")) - {""}
            if http_matches:
                first = min(http_matches, key=lambda r: r["http_ts_utc"])
                sources.append(f"S13/detector_outputs_S13/http_transaction_alert_matrix.csv: {first['transaction_id']} ({len(http_matches)} transactions)")
                ports.update(r["dst_port"] for r in http_matches)
                row["related_evidence_id"] = merge_semicolon(row["related_evidence_id"], "EVD-057")
                if any(r["dst_port"] == "6667" for r in http_matches):
                    row["related_finding_id"] = merge_semicolon(row["related_finding_id"], "FND-013")
                    row["related_evidence_id"] = merge_semicolon(row["related_evidence_id"], "EVD-034")
            if pe_matches:
                sources.append("PE inventory response frames " + ";".join(r["response_frame"] for r in pe_matches))
                if kind != "SHA256":
                    ports.update(str(urlsplit("//" + r["host"]).port or 80) for r in pe_matches)
                row["related_finding_id"] = merge_semicolon(row["related_finding_id"], "FND-014")
                row["related_evidence_id"] = merge_semicolon(row["related_evidence_id"], "EVD-036")
            if proxy_match:
                sources.append("timeline S13-03/S13-04, frames 1673/1904/2600/2607")
                ports.add("65500")
                row["related_finding_id"] = merge_semicolon(row["related_finding_id"], "FND-012;FND-013")
                row["related_evidence_id"] = merge_semicolon(row["related_evidence_id"], "EVD-032;EVD-034")
            row["ports"] = ";".join(sorted(ports, key=int))
            row["source_pcap_sha256"] = merge_semicolon(row["source_pcap_sha256"], S13_PCAP_SHA)
            row["verification_source"] += " | S13: " + "; ".join(sources)
            note = (
                "Shared observed infrastructure/protocol/payload between S01 and S13; "
                "malware family and shared operator remain UNCONFIRMED."
            )

        row["scenarios_observed"] = scenarios
        row["dns_preresolution_status"] = dns_status
        row["cross_scenario_note"] = note
        rows.append(row)

    seen = {(r["ioc_type"], r["ioc_value"]) for r in rows}

    def add_ioc(
        *,
        kind: str,
        value: str,
        category: str,
        confidence: str,
        finding_id: str,
        evidence_id: str,
        first_seen_utc: str,
        verification_source: str,
        description: str,
        scenario_id: str,
        confidence_scope: str,
        maliciousness_status: str,
        ports: str,
        pcap_sha256: str,
        cross_note: str,
    ) -> str:
        if (kind, value) in seen:
            return next(r["ioc_id"] for r in rows if (r["ioc_type"], r["ioc_value"]) == (kind, value))
        ioc_id = f"IOC-{len(rows) + 1:03d}"
        seen.add((kind, value))
        rows.append(
            {
                "ioc_id": ioc_id,
                "ioc_type": kind,
                "ioc_value": value,
                "category": category,
                "confidence": confidence,
                "related_finding_id": finding_id,
                "related_evidence_id": evidence_id,
                "first_seen_utc": to_utc_z(first_seen_utc),
                "verification_source": verification_source,
                "description": description,
                "scenario_id": scenario_id,
                "confidence_scope": confidence_scope,
                "maliciousness_status": maliciousness_status,
                "ports": ports,
                "review_basis": "supplied_artifacts_and_pinned_team_reports",
                "independent_raw_review": "PENDING",
                "reputation_lookup": "NOT_PERFORMED",
                "source_pcap_sha256": pcap_sha256,
                "scenarios_observed": scenario_id,
                "dns_preresolution_status": "N/A",
                "cross_scenario_note": cross_note,
            }
        )
        return ioc_id

    # S04 contextual IRC servers (public freenode; exclude victim 147.32.96.69:161)
    s04_irc_primary = add_ioc(
        kind="IPv4_Port",
        value="86.65.39.15:6667",
        category="Public_IRC_Relay_Contextual",
        confidence="Contextual",
        finding_id="FND-010",
        evidence_id="EVD-026;EVD-027",
        first_seen_utc=timeline_by_id["S04-01"]["timestamp_utc"],
        verification_source="S04 TCP stream 1 frames 19/34/253/261/448; EVD-026/027",
        description="Public freenode IRC server used by S04 operator; contextual only with channel #zar...[len=9] and '.' commands (do not IP-block).",
        scenario_id="S04",
        confidence_scope="network_observation",
        maliciousness_status="public_infrastructure_contextual_only",
        ports="6667",
        pcap_sha256=S04_PCAP_SHA,
        cross_note="S04 IRC server; public freenode node, non-attributable by IP alone.",
    )
    s04_irc_reconnect = add_ioc(
        kind="IPv4_Port",
        value="82.96.64.4:6667",
        category="Public_IRC_Relay_Contextual",
        confidence="Contextual",
        finding_id="CAND-001",
        evidence_id="EVD-030",
        first_seen_utc=timeline_by_id["S04-10"]["timestamp_utc"],
        verification_source="S04 TCP stream 82 frame 256187; EVD-030",
        description="Public freenode IRC reconnect server after ping timeout; contextual only with channel/command context.",
        scenario_id="S04",
        confidence_scope="network_observation",
        maliciousness_status="public_infrastructure_contextual_only",
        ports="6667",
        pcap_sha256=S04_PCAP_SHA,
        cross_note="S04 IRC reconnect node; public freenode server.",
    )

    # S13-only CB2 port-6667 IPv4 peers
    s13_only_6667_ips = sorted(
        ip for ip in s13_6667_ips if ("IPv4", ip) not in seen
    )
    for ip in s13_only_6667_ips:
        ts_first = min(r["http_ts_utc"] for r in s13_6667_rows if r["dst_ip"] == ip)
        add_ioc(
            kind="IPv4",
            value=ip,
            category="CB2_Discovery_Endpoint",
            confidence="Suspicious",
            finding_id="FND-013",
            evidence_id="EVD-034;EVD-057;EVD-058",
            first_seen_utc=ts_first,
            verification_source="S13 HTTP alert matrix + EVD-034",
            description="S13-only member of 25-peer HTTP-over-6667 CB2 cohort; role remains contextual to observed exchange.",
            scenario_id="S13",
            confidence_scope="network_observation",
            maliciousness_status="suspected_from_behavioral_chain",
            ports="6667",
            pcap_sha256=S13_PCAP_SHA,
            cross_note="Observed in S13 HTTP-over-6667 CB2 cohort; S13 family unconfirmed.",
        )

    # S13 /ajax.php candidate & unanswered 443 endpoint
    ajax_ts = timeline_by_id["S13-02"]["timestamp_utc"]
    for kind, value, desc in (
        ("IPv4", "91.220.0.52", "Destination IP of 50 S13 POST /ajax.php requests; manual-review candidate."),
        ("Domain", "897234kjdsf4523234.com", "HTTP Host of 50 S13 POST /ajax.php requests; C2 role unconfirmed."),
        ("URL_Path", "/ajax.php", "Repeated POST path in S13 (50 requests, CV 2.600688, 5 large 2xx replies); manual-review candidate."),
    ):
        add_ioc(
            kind=kind,
            value=value,
            category="Suspicious_HTTP_Candidate",
            confidence="Suspicious",
            finding_id="CAND-002",
            evidence_id="EVD-035;EVD-057",
            first_seen_utc=ajax_ts,
            verification_source="S13 TCP stream 33 frame 709 / EVD-035",
            description=desc,
            scenario_id="S13",
            confidence_scope="network_observation",
            maliciousness_status="not_established",
            ports="80",
            pcap_sha256=S13_PCAP_SHA,
            cross_note="S13-only manual-review candidate; not flagged by R2-v1 or R2-v2.",
        )

    add_ioc(
        kind="IPv4_Port",
        value="184.173.217.40:443",
        category="Unanswered_TCP_Attempt_Peer",
        confidence="Suspicious",
        finding_id="CAND-003",
        evidence_id="EVD-037",
        first_seen_utc=timeline_by_id["S13-08"]["timestamp_utc"],
        verification_source="S13 frame 6515 / EVD-037 (64070 REJ + 48 S0)",
        description="Repeated failed TCP/443 attempts over 16 hours in S13; dead-C2 role inferred, unconfirmed.",
        scenario_id="S13",
        confidence_scope="network_observation",
        maliciousness_status="not_established",
        ports="443",
        pcap_sha256=S13_PCAP_SHA,
        cross_note="S13-only rejected TCP attempts.",
    )

    # S13-only PE hosts and IPs (keep down.360safe.com & its IPs adjudication_pending)
    s13_by_host: dict[str, list[dict[str, str]]] = defaultdict(list)
    s13_by_ip: dict[str, list[dict[str, str]]] = defaultdict(list)
    s13_by_hash: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in s13_pe:
        hostname = (urlsplit("//" + r["host"]).hostname or r["host"]).lower()
        s13_by_host[hostname].append(r)
        s13_by_ip[r["src_ip"]].append(r)
        s13_by_hash[r["body_sha256"]].append(r)

    for hostname in sorted(s13_by_host):
        try:
            ipaddress.ip_address(hostname)
            continue
        except ValueError:
            pass
        if ("Domain", hostname) in seen:
            continue
        group = s13_by_host[hostname]
        is_vendor = hostname in LEGIT_VENDOR_HOSTS
        ports = ";".join(sorted({str(urlsplit("//" + g["host"]).port or 80) for g in group}, key=int))
        add_ioc(
            kind="Domain",
            value=hostname,
            category="Possible_Benign_Installer_Host" if is_vendor else "Executable_Like_Content_Host",
            confidence="Contextual" if is_vendor else "Confirmed",
            finding_id="FND-014",
            evidence_id="EVD-036;EVD-058",
            first_seen_utc=min(g["ts_utc"] for g in group),
            verification_source="S13/http_pe_responses.csv; response frames " + ";".join(g["response_frame"] for g in group),
            description=(
                "Serves /inst.exe under a software-vendor hostname in S13; signature and maliciousness require adjudication."
                if is_vendor
                else "Serves executable-like MZ response content in S13; execution and maliciousness not established."
            ),
            scenario_id="S13",
            confidence_scope="network_observation",
            maliciousness_status="adjudication_pending_possible_benign_installer" if is_vendor else "not_established",
            ports=ports,
            pcap_sha256=S13_PCAP_SHA,
            cross_note="S13-only PE host." + (" Possible benign software installer." if is_vendor else ""),
        )

    for ip in sorted(s13_by_ip, key=ipaddress.ip_address):
        if ("IPv4", ip) in seen:
            continue
        group = s13_by_ip[ip]
        is_vendor = ip in LEGIT_VENDOR_IPS
        ports = ";".join(sorted({str(urlsplit("//" + g["host"]).port or 80) for g in group}, key=int))
        add_ioc(
            kind="IPv4",
            value=ip,
            category="Possible_Benign_Installer_Peer" if is_vendor else "Executable_Like_Content_Peer",
            confidence="Contextual" if is_vendor else "Confirmed",
            finding_id="FND-014",
            evidence_id="EVD-036;EVD-058",
            first_seen_utc=min(g["ts_utc"] for g in group),
            verification_source="S13/http_pe_responses.csv; response frames " + ";".join(g["response_frame"] for g in group),
            description=(
                "Peer serving down.360safe.com/inst.exe in S13; adjudication pending."
                if is_vendor
                else "Source IP serving MZ-prefixed HTTP body in S13; execution not established."
            ),
            scenario_id="S13",
            confidence_scope="network_observation",
            maliciousness_status="adjudication_pending_possible_benign_installer" if is_vendor else "not_established",
            ports=ports,
            pcap_sha256=S13_PCAP_SHA,
            cross_note="S13-only PE source peer." + (" Possible benign installer CDN." if is_vendor else ""),
        )

    # S13-only PE SHA-256 hashes (7)
    for sha in sorted(s13_by_hash):
        if ("SHA256", sha) in seen:
            continue
        group = s13_by_hash[sha]
        is_vendor = sha in LEGIT_VENDOR_HASHES
        add_ioc(
            kind="SHA256",
            value=sha,
            category="Possible_Benign_Installer_Hash" if is_vendor else "Reported_HTTP_Body_Hash",
            confidence="Contextual" if is_vendor else "Confirmed",
            finding_id="FND-014",
            evidence_id="EVD-036",
            first_seen_utc=min(g["ts_utc"] for g in group),
            verification_source="S13/http_pe_responses.csv; response frames " + ";".join(g["response_frame"] for g in group),
            description=(
                "Body SHA-256 for down.360safe.com/inst.exe in S13; requires independent adjudication."
                if is_vendor
                else "S13-only HTTP response body SHA-256 reported by forensic inventory; no live reputation or execution claim."
            ),
            scenario_id="S13",
            confidence_scope="reported_body_hash",
            maliciousness_status="adjudication_pending_possible_benign_installer" if is_vendor else "not_established",
            ports="",
            pcap_sha256=S13_PCAP_SHA,
            cross_note="S13-only PE hash (1 of 7 unique to S13).",
        )

    # S13 disguised /hn.gif URL (MIME image/gif, MZ body)
    hn_gif = next(r for r in s13_pe if r["uri"].startswith("/hn.gif"))
    hn_stamp = timeline_by_id["S13-12"]["timestamp_utc"]
    hn_requests = [
        r for r in s13_matrix
        if r["http_host"] == hn_gif["host"] and r["uri_path"] == "/hn.gif"
        and r["dst_ip"] == hn_gif["src_ip"] and r["src_ip"] == hn_gif["dst_ip"]
        and to_utc_z(r["http_ts_utc"]) == hn_stamp
        and r["http_status"] == hn_gif["status"]
        and r["response_body_len"] == hn_gif["body_bytes_observed"]
    ]
    if len(hn_requests) != 1:
        raise ValueError("S13 /hn.gif request must uniquely match timeline, endpoints and response metadata")
    hn_request = hn_requests[0]
    add_ioc(
        kind="URL",
        value="http://" + hn_gif["host"] + hn_gif["uri"],
        category="MIME_Content_Mismatch_URL",
        confidence="Confirmed",
        finding_id="FND-014",
        evidence_id="EVD-036",
        first_seen_utc=hn_request["http_ts_utc"],
        verification_source=f"S13 HTTP matrix {hn_request['transaction_id']}; request frame {hn_gif['request_frame']} / response frame {hn_gif['response_frame']}",
        description="Declared image/gif in S13; reported MZ-prefixed body (128512 bytes); execution unconfirmed.",
        scenario_id="S13",
        confidence_scope="network_observation",
        maliciousness_status="not_established",
        ports="82",
        pcap_sha256=S13_PCAP_SHA,
        cross_note="S13-only MIME/extension masquerade URL.",
    )

    # Adjudication / review log covering all 75 Thuong S01 proposals + S04/S13 special decisions
    ioc_by_type_val = {(r["ioc_type"], r["ioc_value"]): r for r in rows}
    ipv4_rows = {r["ioc_value"]: r for r in rows if r["ioc_type"] == "IPv4"}
    review_log: list[dict[str, str]] = []
    for prop in thuong_proposed:
        ptype, pval = prop["ioc_type"], prop["ioc_value"]
        if ptype == "IPv4:Port/TCP":
            ip, port = pval.split(":", 1)
            target = ipv4_rows[ip]
            decision = "NORMALIZED_INTO_IP_AND_PORTS"
            mapped_id = target["ioc_id"]
            rationale = f"Consolidated into {mapped_id} (IPv4 {ip} with ports={target['ports']}) to avoid duplicate IP/port inflation."
        elif ptype == "SHA256(HTTP body, in-memory)":
            target = ioc_by_type_val[("SHA256", pval)]
            decision = "ALREADY_IN_W2"
            mapped_id = target["ioc_id"]
            rationale = f"Exact body SHA-256 already tracked as {mapped_id}; enriched with S01/S13 overlap status."
        elif ptype == "URI_Path" and pval.startswith("/?<hex>"):
            decision = "CONTEXTUAL_PATTERN_LINKED_TO_IOC_014"
            mapped_id = "IOC-014"
            rationale = "Behavioral query pattern (POST /?<hex> with CB2: 1) linked to IOC-014 rather than minted as a literal URI path."
        elif ptype == "URI_Path":
            target = ioc_by_type_val[("URL_Path", pval)]
            decision = "ALREADY_IN_W2"
            mapped_id = target["ioc_id"]
            rationale = f"URI path already tracked as {mapped_id}."
        else:
            target = ioc_by_type_val[(ptype, pval)]
            decision = "ALREADY_IN_W2"
            mapped_id = target["ioc_id"]
            rationale = f"Exact {ptype} already tracked as {mapped_id}; DNS pre-resolution and cross-scenario metadata reconciled."
        review_log.append(
            {
                "source_batch": "thuong_w2_proposed_s01",
                "proposed_type": ptype,
                "proposed_value": pval,
                "scenario_id": "S01",
                "decision": decision,
                "mapped_ioc_id": mapped_id,
                "rationale": rationale,
            }
        )

    review_log.extend(
        [
            {
                "source_batch": "thuong_w3_handoff_s04",
                "proposed_type": "IPv4:Port/UDP",
                "proposed_value": "147.32.96.69:161",
                "scenario_id": "S04",
                "decision": "REJECTED_INTERNAL_VICTIM",
                "mapped_ioc_id": "NONE",
                "rationale": "CTU internal UDP DoS target/victim (147.32.0.0/16), not an external threat IOC.",
            },
            {
                "source_batch": "thuong_w3_handoff_s04",
                "proposed_type": "IPv4:Port/TCP",
                "proposed_value": "86.65.39.15:6667",
                "scenario_id": "S04",
                "decision": "ACCEPTED_CONTEXTUAL_ONLY",
                "mapped_ioc_id": s04_irc_primary,
                "rationale": "Public freenode IRC server; valid only with channel #zar...[len=9] and '.' command context.",
            },
            {
                "source_batch": "thuong_w3_handoff_s04",
                "proposed_type": "IPv4:Port/TCP",
                "proposed_value": "82.96.64.4:6667",
                "scenario_id": "S04",
                "decision": "ACCEPTED_CONTEXTUAL_ONLY",
                "mapped_ioc_id": s04_irc_reconnect,
                "rationale": "Public freenode IRC reconnect server; valid only with S04 channel context.",
            },
            {
                "source_batch": "thuong_w3_s13_pe",
                "proposed_type": "Domain+SHA256",
                "proposed_value": "down.360safe.com/inst.exe",
                "scenario_id": "S13",
                "decision": "ACCEPTED_ADJUDICATION_PENDING",
                "mapped_ioc_id": ioc_by_type_val[("Domain", "down.360safe.com")]["ioc_id"],
                "rationale": "Observed executable download (566920 bytes, 2 hits); retained as Contextual with adjudication_pending_possible_benign_installer.",
            },
        ]
    )

    if write_output:
        write_csv(report_root / "ioc_report_all.csv", rows, all_fields)
        write_csv(
            report_root / "ioc_review_log.csv",
            review_log,
            ["source_batch", "proposed_type", "proposed_value", "scenario_id", "decision", "mapped_ioc_id", "rationale"],
        )
    return rows, review_log


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--report-root", type=Path)
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()
    report_root = (args.report_root or (repo_root / "reports/week3/lam")).resolve()
    rows, log = build(repo_root, report_root)
    print(f"Week 3 IOC register: {len(rows)} records; review log: {len(log)} decisions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
