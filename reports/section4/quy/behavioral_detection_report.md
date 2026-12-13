# Behavioral detection report

## Exploratory threshold lock

`behavioral-v1` was frozen at **2026-12-09T13:30:32Z** before synthetic and real comparison runs. The [config lock](config_lock.sha256) records SHA-256 `367cabd155d629dc798fb3777479c1c8e04ed514ac31e51999ebef780577fa7e`. The first capture run and the final run had identical execution matrices. Implementation changes after the first run improved status and reason handling without changing thresholds. These CTU scenarios are familiar project datasets and the comparison is exploratory.

| Rule | Frozen thresholds and rationale |
|---|---|
| RULE-004 | In an hour, require ≥10 connections, ≥5 positive gaps and ≥120 s of observed span. Median IAT 5–900 s and population CV ≤0.30 flag sustained low-dispersion starts. The historical timing work supplied 10/5 and the 0.30 CV heuristic. More than 10% coincident timestamps or a reused UID merits quality review. At least 60% of positive gaps ≤1 s indicates a burst. Require ≥80% packet response-field coverage and replies on ≥50% of observed rows with known responder counts to reduce noisy failed-retry candidates. |
| RULE-005 | In an hour, require ≥20 query observations, ≥10 distinct full names and ≥70% known rcode coverage. At least half of distinct names must have a label ≥20 chars and ≥3.5 bits per character, and at least half of known rcodes must be NXDOMAIN. The conjunction is exploratory and guards against lexical-only findings in healthy rotating names. |
| RULE-006 | At least 10 MiB of known originator payload bytes in connections starting in a minute. The cutoff focuses volume review on larger transfers. |
| RULE-007 | At least one connection has ≥500 originator packets, ≥1 s duration, ≥100 mean originator packets/s and a responder/originator packet ratio ≤0.05. The packet count and rate magnitudes follow the prior forensic screening convention with connection-level mean rate in this module. Duration and replies constrain sparse observations and ordinary paired exchanges. |
| RULE-008 | In a minute, require ≥1 MiB of originator payload, ≥3 connections each sending ≥64 KiB and an originator share ≥0.90 with paired byte coverage. These thresholds flag repeated asymmetric transfers for review. |

## Source and capture checks

All three local PCAP hashes match `configs/scenarios.json` and Thương's run metadata. `TZ=UTC capinfos -M -c -a -e` confirmed packet counts and UTC bounds. The S04 and S13 Zeek directories include completion markers, the same Zeek image digest, capture metadata, and matching project PCAP SHA-256 sidecars. S01 uses the historical extraction whose log counts match the Week 3 record. It lacks a local extraction marker and hash sidecar. Matching capture hashes and bounded log timestamps support provenance, with the legacy derivation recorded as source-reported. The hashes lock the exact inputs used here. [Capture run manifest](results_v1/capture_run_manifest.json) · [Historical local input manifest](historical_local_inputs.sha256)

| Scenario | Identity | PCAP frames | PCAP UTC start → end | Zeek conn / DNS rows |
|---|---|---:|---|---:|
| S01 | Neris / Botnet-42 | 323,154 | 2011-08-10 09:01:40.475792 → 13:49:29.289628 | 31,735 / 59,413 |
| S04 | Rbot / Botnet-45 | 256,712 | 2011-08-15 10:13:59.936948 → 11:20:10.945482 | 191 / 297 |
| S13 | Botnet-54 / family UNCONFIRMED | 440,625 | 2011-08-15 15:17:05.350965 → 2011-08-16 07:35:10.798352 | 88,048 / 15,447 |

Every module uses TCP or UDP connections originated in the configured CTU observation CIDR, including links to internal responders. DNS additionally selects configured resolver ports. CTU labels, infected-IP lists, IOC membership, and forensic verdicts play no part in computing features or thresholds.

## Cross-scenario results

Units are directed endpoint windows with at least one in-scope record. `Alerts` counts rule hits. Outbound flow can emit three rule decisions for each unit. UNKNOWN counts decisions with insufficient or uncertain evidence. [CSV](results_v1/capture_execution_matrix.csv) · [JSON](results_v1/capture_execution_matrix.json) · [Candidate hits](results_v1/candidate_rule_hits.svg) · [Decision coverage](results_v1/decision_coverage.svg)

| Scenario | Module | Execution | Units | Alerts | UNKNOWN |
|---|---|---|---:|---:|---:|
| S01 | Beaconing | SUCCESS_WITH_ALERTS | 6,238 | 2 | 0 |
| S01 | DNS anomaly | SUCCESS_NO_ALERTS | 2,935 | 0 | 3 |
| S01 | Outbound flow | SUCCESS_NO_ALERTS | 16,676 | 0 | 56 |
| S04 | Beaconing | SUCCESS_NO_ALERTS | 18 | 0 | 0 |
| S04 | DNS anomaly | SUCCESS_NO_ALERTS | 1 | 0 | 0 |
| S04 | Outbound flow | SUCCESS_WITH_ALERTS | 28 | 2 | 12 |
| S13 | Beaconing | SUCCESS_WITH_ALERTS | 3,217 | 11 | 0 |
| S13 | DNS anomaly | SUCCESS_NO_ALERTS | 24 | 0 | 0 |
| S13 | Outbound flow | SUCCESS_WITH_ALERTS | 11,475 | 1 | 112 |

DNS yielded 58,483, 273 and 15,183 query observations in S01, S04 and S13. Known rcodes numbered 25,517, 64 and 7,511 respectively, with 330, 0 and 128 NXDOMAIN observations. S04's resolver window had 209 queries without reply metadata. Thương's separately deduplicated packet catalog reported 265 `irc.freenode.net` queries and 225 retransmission observations. Resolver retries, query diversity, and response coverage are useful context for the zero DNS hits. S13's EVD-040 documents a shared answer set and TTLs of 2,083–3,600 s. **Fast-flux remains UNCONFIRMED.** [S04 DNS report](../../../analysis/network-forensics/S04/dns_findings.csv) · [S13 EVD-040](../../../analysis/network-forensics/S13/packet_evidence.md#evd-040--dns-không-thấy-fast-flux-ở-domain-của-bot)

## Independent evidence comparison

The [alert index](results_v1/capture_alert_index.csv) contains the original rule decisions. The separate [evidence review](results_v1/evidence_review.csv) joins them to the merged forensic tables by directed source, destination, responder port, protocol and UTC window. HTTP counts use request timestamps and TCP stream counts use stream starts. Representative frames support navigation. Fourteen observations have a window-level association, and two rule hits share the same directly matched S04 connection. Each candidate's independent target verdict remains UNVERIFIED.

- **S01.** One periodicity window includes 26 `finalcortex.com` requests (CV 0.200083). EVD-011 and EVD-043 cover this endpoint and associated DNS resolution. The second window contains 10 `/gen.php` requests. Thương's prior TCP retry and capture duplicate findings explain why connection counts and packet-stream units need separate interpretation. [/S01 evidence](../../../analysis/network-forensics/S01/packet_evidence.md)
- **S04.** RULE-006 and RULE-007 both identify the UDP start window at 10:32 UTC. Zeek `conn.log` line 176 and Thương's `S04-UDP8` share the five-tuple and microsecond start time. Zeek shows 115,218 originator packets over 1,134.477642 s, a mean 101.56 packets/s, 0 responder packets, 172,307,588 originator payload bytes and 175,533,692 originator IP bytes. The packet report counts 115,274 reassembled datagrams and separately 255,277 IP packets including fragments, with a 252 IP-packets/s peak. The independently read PCAP gives frame 449 at 10:32:37.251918Z and frame 451 at 10:32:37.252098Z, respectively 1,117.314970 and 1,117.315150 s after capture start. Thi and Thương associate the UDP activity with the preceding IRC command. Target impact remains unmeasured. [Thi's evidence](../../week3/thi/cross_scenario_behavior_evidence.md) · [Thương's EVD-028](../../../analysis/network-forensics/S04/packet_evidence.md#evd-028--udp-flood-bắt-đầu-1666-ms-sau-lệnh-udpflood)
- **S13.** One 19:00 UTC window includes 24 `/ajax.php` requests and has a connection-start CV of 0.002744. EVD-035 describes the broader 50-POST set. Whole-capture HTTP request variation and a one-hour connection-start result characterize different observation sets. Ten other periodicity windows overlap `/gen.php` traffic. The one RULE-008 hit overlaps 28 directed TCP stream starts to the endpoint discussed in EVD-032, EVD-034 and EVD-039. The window contains 1,263,361 originator payload bytes. Proxy activity is an evidence-supported contextual explanation, and exfiltration remains UNVERIFIED. [S13 evidence](../../../analysis/network-forensics/S13/packet_evidence.md)

## Synthetic controls

The [fixture generator](../../../scripts/section4_controls.py) creates static metadata with fixed UTC times and documentation addresses. All three modules succeeded. The fixture yields one periodicity hit, one DNS lexical/NXDOMAIN hit, one flood-review hit and one repeated-outbound-transfer hit. The paired download and software update, frequent legitimate periodic HTTP/DNS, healthy CDN answers, and internal resolver controls produced no alerts in their respective modules. The fast DNS connection control also produced no outbound-flow alerts. These controls exercise specific thresholds. Real legitimate traffic can share the same cadence, query failure profile or directional transfer features. [Synthetic matrix](results_v1/synthetic_execution_matrix.csv) · [Synthetic manifest](results_v1/synthetic_run_manifest.json)
