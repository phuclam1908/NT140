#!/usr/bin/env python3
"""Build a contextual IOC register from supplied records, without live lookups."""
import argparse
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from .lam_week2_review import ROOT, default_handoff, handoff_paths, read_csv, write_csv
else:
    from lam_week2_review import ROOT, default_handoff, handoff_paths, read_csv, write_csv


def build(report, handoff):
    matrix = read_csv(handoff_paths(handoff)[0] / "http_transaction_alert_matrix.csv")
    pe = read_csv(report / "sources/http_pe_responses.csv")
    rows = read_csv(report / "sources/week1_ioc_report.csv")
    original_fields = list(rows[0])
    source_sha = "b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36"

    def first(selected):
        return min(r["http_ts_utc"] for r in selected) if selected else ""

    def peers(ip):
        return [r for r in matrix if r["dst_ip"] == ip]

    def first_observation(row, selected, supporting_evidence):
        observed = min(selected, key=lambda r: datetime.fromisoformat(r["http_ts_utc"]))
        timestamp = datetime.fromisoformat(observed["http_ts_utc"]).astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        row.update(first_seen_utc=timestamp, verification_source="HTTP matrix " + observed["transaction_id"] + " at " + timestamp + "; EVD-054; supporting context: " + supporting_evidence)
        evidence = row["related_evidence_id"].split(";")
        row["related_evidence_id"] = ";".join(dict.fromkeys(evidence + ["EVD-054"]))

    def annotate(row, scope="network_observation", maliciousness="not_established", ports=""):
        row.update(scenario_id="S01", confidence_scope=scope, maliciousness_status=maliciousness, ports=ports, review_basis="supplied_artifacts_and_pinned_team_reports", independent_raw_review="PENDING", reputation_lookup="NOT_PERFORMED", source_pcap_sha256=source_sha)
        return row

    descriptions = {
        "IOC-001": ("CB2_Discovery_Endpoint", "Observed HTTP CB2 exchange on port 6667; C2 role inferred from the chain.", "6667"),
        "IOC-002": ("SOCKS5_Relay_Peer", "Endpoint returned by CB2; SOCKS5 CONNECT and SMTP relay described by team evidence. Full C2 function remains inferred.", "65500"),
        "IOC-003": ("Contextual_Port", "TCP 65500 is contextual to 212.117.171.138 and SOCKS5 evidence; the port alone is not a malicious signature.", "65500"),
        "IOC-004": ("HTTP_Checkin_And_Content_Delivery_Peer", "Same IP receives /sn.php on 888 and serves executable-like HTTP content on 2012/88; /sn.php C2 remains unconfirmed.", "88;888;2012"),
        "IOC-005": ("Suspicious_HTTP_Host", "Host of repeated /sn.php requests with long hexadecimal parameters; periodicity/C2/exfiltration unconfirmed.", "888"),
        "IOC-006": ("Contextual_Port", "HTTP on TCP 888 in this capture; a port alone does not establish maliciousness.", "888"),
        "IOC-007": ("Suspicious_HTTP_Path", "Repeated /sn.php with long hex query parameters at two peers; not independently confirmed as C2.", "80;888"),
        "IOC-008": ("Executable_Like_Content_Peer", "Peer serves MZ-prefixed HTTP response bodies according to supplied forensic inventory; execution and file maliciousness not established.", "80"),
        "IOC-009": ("Executable_Like_Content_Host", "Corrected Host nocomcom.com; response-body evidence supports executable-like content delivery.", "80"),
        "IOC-010": ("Executable_Like_Content_URL", "Request frame 718 and response 899; body length 28160 and MZ prefix reported. No execution claim.", "80"),
        "IOC-011": ("Executable_Like_Content_URL", "Request frame 1744 and response 1918; reported MZ body of 93696 bytes; corrected full URL and request timestamp.", "80"),
        "IOC-012": ("Executable_Like_Content_URL", "Request frame 2024 and response 2241; reported MZ body of 93184 bytes; corrected full URL and request timestamp.", "80"),
        "IOC-013": ("Contextual_User_Agent", "IE6-like User-Agent observed at frame 4491. The string alone does not prove browser spoofing or malware authorship.", "888"),
        "IOC-014": ("CB2_HTTP_Header", "CB2: 1 observed in HTTP requests on 6667. Its exclusivity to Neris has not been independently established.", "6667"),
    }
    for row in rows:
        category, description, ports = descriptions[row["ioc_id"]]
        row.update(category=category, description=description)
        row["ioc_value"] = row["ioc_value"].replace("nomcom.com", "nocomcom.com")
        annotate(row, ports=ports)
        if row["ioc_id"] in ("IOC-003", "IOC-006", "IOC-013"):
            row["confidence"] = "Contextual"
        if row["ioc_id"] in ("IOC-001", "IOC-002", "IOC-014"):
            row["maliciousness_status"] = "suspected_from_behavioral_chain"
        if row["ioc_id"] == "IOC-002": row["related_evidence_id"] = "EVD-002;EVD-007"
        if row["ioc_id"] == "IOC-004":
            row.update(related_finding_id="FND-002;FND-003", related_evidence_id="EVD-008;EVD-010;EVD-025;EVD-053")
            first_observation(row, peers("60.190.223.75"), "EVD-053 transfer; EVD-008/025 later HTTP behavior")
        if row["ioc_id"] == "IOC-005":
            first_observation(row, [r for r in matrix if urlsplit("//" + r["http_host"]).hostname == row["ioc_value"]], "EVD-003/008 later /sn.php, frame 4491")
        if row["ioc_id"] == "IOC-006":
            first_observation(row, [r for r in matrix if r["dst_ip"] == "60.190.223.75" and r["dst_port"] == "888"], "EVD-003/008 later /sn.php, frame 4491")
        if row["ioc_id"] == "IOC-007":
            first_observation(row, [r for r in matrix if r["uri_path"] == "/sn.php"], "EVD-003/008 later /sn.php, frame 4491")
        if row["ioc_id"] in ("IOC-008", "IOC-009"):
            row["related_evidence_id"] = "EVD-009;EVD-010"
            selected = peers("195.88.191.59") if row["ioc_id"] == "IOC-008" else [r for r in matrix if urlsplit("//" + r["http_host"]).hostname == row["ioc_value"]]
            first_observation(row, selected, "EVD-010 body inventory; EVD-009 later response at frame 899")
        if row["ioc_id"] in ("IOC-001", "IOC-014"):
            row.update(first_seen_utc=first(peers("200.171.4.222")), verification_source="Request frame 2294 / response 2297; EVD-024", related_evidence_id="EVD-001;EVD-024")
        if row["ioc_id"] in ("IOC-011", "IOC-012"):
            path = "/bl/client.exe" if row["ioc_id"] == "IOC-011" else "/sv/fjuivgfhurew.exe"
            body = next(r for r in pe if urlsplit(r["uri"]).path == path)
            row.update(ioc_value="http://nocomcom.com" + body["uri"], related_evidence_id="EVD-010", first_seen_utc=first([r for r in peers("195.88.191.59") if r["uri_path"] == path]), confidence="Confirmed", verification_source="Reported request/response frames " + body["request_frame"] + "/" + body["response_frame"])
    seen = {(r["ioc_type"], r["ioc_value"]) for r in rows}

    def add(kind, value, finding, evidence, category, timestamp, source, description, confidence="Suspicious", ports="", maliciousness="not_established", scope="network_observation"):
        if (kind, value) in seen: return
        seen.add((kind, value))
        row = dict(ioc_id=f"IOC-{len(rows)+1:03d}", ioc_type=kind, ioc_value=value, category=category, confidence=confidence, related_finding_id=finding, related_evidence_id=evidence, first_seen_utc=timestamp, verification_source=source, description=description)
        rows.append(annotate(row, scope, maliciousness, ports))

    add("Domain", "finalcortex.com", "FND-004", "EVD-011;EVD-049", "Dataset_C2_Associated_HTTP_Host", first(peers("31.192.109.167")), "HTTP matrix and supplied Argus associations", "54 HTTP transactions; 53 direct and one overlap association. Label association is not transaction-level proof.", ports="80", maliciousness="dataset_c2_association")
    add("IPv4", "31.192.109.167", "FND-004", "EVD-011;EVD-012", "Dataset_C2_Associated_Peer", first(peers("31.192.109.167")), "HTTP matrix and supplied Argus associations", "Peer of finalcortex HTTP GET/POST sequence.", ports="80", maliciousness="dataset_c2_association")
    for path in ("/snapbn/ip.php", "/snapbn/gate.php"):
        add("URL_Path", path, "FND-004", "EVD-011;EVD-049", "Contextual_HTTP_Path", first([r for r in peers("31.192.109.167") if r["uri_path"] == path]), "HTTP matrix", "Use with finalcortex Host and destination context.", ports="80", maliciousness="dataset_c2_association")
    for kind, value in (("Domain", "mewgost.com"), ("IPv4", "94.63.150.20")):
        add(kind, value, "FND-002", "EVD-008;EVD-055", "Suspicious_HTTP_Peer", first([r for r in peers("94.63.150.20") if r["uri_path"] == "/sn.php"]), "HTTP matrix + /sn.php timing", "Eight /sn.php requests; periodicity/C2/exfiltration unconfirmed.", ports="80")
    for ip in sorted({r["dst_ip"] for r in matrix if r["dst_port"] == "6667"}, key=ipaddress.ip_address):
        add("IPv4", ip, "FND-001", "EVD-024", "CB2_Discovery_Endpoint", first([r for r in peers(ip) if r["dst_port"] == "6667"]), "HTTP matrix + team EVD-024", "Member of 17-peer HTTP-over-6667 cohort; individual peer role remains contextual to observed exchanges.", ports="6667", maliciousness="suspected_from_behavioral_chain")
    for host in sorted({r["host"] for r in pe}):
        domain = urlsplit("//" + host).hostname
        try: ipaddress.ip_address(domain)
        except ValueError:
            add("Domain", domain, "FND-003", "EVD-010", "Executable_Like_Content_Host", first([r for r in matrix if r["http_host"] == host]), "Forensic body inventory + HTTP matrix", "Serves executable-like response content in historical S01 evidence; current reputation not queried.", confidence="Confirmed", ports=";".join(sorted({r["dst_port"] for r in matrix if r["http_host"] == host})))
    for ip in sorted({r["src_ip"] for r in pe}, key=ipaddress.ip_address):
        add("IPv4", ip, "FND-003", "EVD-010", "Executable_Like_Content_Peer", first(peers(ip)), "Forensic body inventory + HTTP matrix", "Reported source of MZ-prefixed HTTP bodies; content maliciousness and execution not established.", confidence="Confirmed", ports=";".join(sorted({r["dst_port"] for r in peers(ip)})))
    by_hash = defaultdict(list)
    for r in pe: by_hash[r["body_sha256"]].append(r)
    for sha, group in sorted(by_hash.items()):
        add("SHA256", sha, "FND-003", "EVD-010", "Reported_HTTP_Body_Hash", min(r["ts_utc"] for r in group), "sources/http_pe_responses.csv; response frames " + ";".join(r["response_frame"] for r in group), "Body SHA-256 reported by forensic inventory; not recomputed without PCAP. No live reputation or execution claim.", confidence="Confirmed", scope="reported_body_hash")
    bd = next(r for r in pe if urlsplit(r["uri"]).path == "/bd.jpg")
    add("URL", "http://" + bd["host"] + bd["uri"], "FND-003", "EVD-025", "MIME_Content_Mismatch_URL", first([r for r in matrix if r["uri_path"] == "/bd.jpg"]), "Request frame 3820 / response frame 3895", "Declared image/jpeg; reported MZ-prefixed body. ATT&CK interpretation needs incident context.", confidence="Confirmed", ports="88")
    for ip, port, finding, evidence in (("209.85.225.27", "25", "FND-005", "EVD-013;EVD-051"), ("212.117.174.7", "4506", "FND-006", "EVD-014;EVD-052")):
        add("IPv4_Port", ip + ":" + port, finding, evidence, "Unanswered_TCP_Attempt_Peer", "2011-08-10T09:17:58.456138Z" if port == "25" else "2011-08-10T09:28:00.380446Z", "Pinned forensic " + evidence.replace(";", "; supporting "), "Repeated SYN attempts with no observed reply; this does not establish that the destination is malicious.", ports=port)
    fields = original_fields + ["scenario_id", "confidence_scope", "maliciousness_status", "ports", "review_basis", "independent_raw_review", "reputation_lookup", "source_pcap_sha256"]
    for row in rows:
        if row["first_seen_utc"]:
            row["first_seen_utc"] = datetime.fromisoformat(row["first_seen_utc"].replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    write_csv(report / "ioc_report.csv", rows, fields)
    baseline = {r["ioc_id"]: r for r in read_csv(report / "sources/week1_ioc_report.csv")}
    changes = [dict(ioc_id=r["ioc_id"], field=k, previous=baseline[r["ioc_id"]][k], current=r[k]) for r in rows if r["ioc_id"] in baseline for k in original_fields if r[k] != baseline[r["ioc_id"]][k]]
    write_csv(report / "ioc_changes.csv", changes, ["ioc_id", "field", "previous", "current"])
    print(f"IOC register: {len(rows)} records; original 14 IDs preserved")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report-root", type=Path, default=ROOT / "reports/week2/lam")
    p.add_argument("--handoff-root", type=Path)
    a = p.parse_args()
    build(a.report_root.resolve(), (a.handoff_root or default_handoff(a.report_root)).resolve())
