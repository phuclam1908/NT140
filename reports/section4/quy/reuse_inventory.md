# Section 4 reuse inventory

Owner: Nguyễn Đình Quý. Fetched `origin/dev` and confirmed the existing feature branch was already based on `609a611e3e064387f2856630a20f4b30e78806df`. The GitHub API reported PRs #14, #15, #16 and #18 merged and PR #17 open. Read PR #17 at `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` via a fetched ref. The baseline run before implementation passed 252 tests and 13 subtests in 28.98 s.

| Source | Reuse and boundary |
|---|---|
| `beaconing_prototype.py` | Directional grouping approach, positive IATs, zero-gap accounting and response coverage. Import would run historical analysis and write Week 1 output. |
| `week3_traffic.stats` | Reuse mean, median, population SD and CV for positive start gaps, with explicit nulls when unavailable. |
| `normalize_http_alerts` | Reuse physical-line Zeek JSON reader and deterministic CSV writer. The HTTP normalizer itself stays outside the new path. |
| `forensics_extract.entropy` | Reuse Shannon character entropy. Forensics has separate query/response frame matching, packet bursts and stream counting. Its artifacts are independent comparison sources. |
| `week3_cli.py`, `week3_detection.py`, `configs/scenarios.json` | Reuse scenario paths, observation network metadata and the fresh-output convention. The historical runner's infected-host default stays specific to that pipeline. |
| Thi/Thương reports and Lâm's finding/evidence registries | Independent context for UDP flood, DNS resolver observations, S01 retry/split artifacts and S13 protocol/application evidence. Historical reports and pipeline stay intact, including T1571, T1071.001 R2-v1, T1105, R2-v2 and experimental outputs. |

Scenarios S01, S04 and S13 each have local PCAP and Zeek JSON Lines `conn.log` / `dns.log`. Connection records expose origin/responder tuple, connection start, UID, optional duration and directional payload/IP bytes and packet counts. DNS records expose transaction start, endpoints, UID and transaction ID, query name, optional rcode/answers/TTLs and sometimes RTT. Thương's `dns_queries_full.csv.gz` uses query-frame identity with separately linked responses, while `flood_candidates.csv` uses destination and packet stream/timing statistics. These are different units from Zeek. S04 has HTTP absence evidence, and its separate ICMP capture is unavailable. S13 Argus and verified clock alignment remain unavailable. See the provenance report for measured hashes and lineage checks.

Missing functionality on dev: standalone behavioral modules with fixed windows, completeness statuses, candidate rules and exhaustive unit exports. Implement `src.detection.behavioral.beaconing`, `dns_anomaly`, `outbound_flow` and `src.behavioral_cli`. Use scenario network membership as an observation scope, without using the infected cohort to select or score records.

PR #17 accepts `normalized_csv`, requires positive frozen window lengths for time windows, uses `csv_record:N` binding and verifies canonical rule locks. Export compatible source rows and rule contracts with nullable features kept in the original feature object. Independent ledger labeling and cohort completeness remain Lâm's work.
