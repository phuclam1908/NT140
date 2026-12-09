# NT140 — Section 4 Independent Technical Validation Report

- **Audit date:** 2026-12-09 (UTC)
- **Workspace:** `/home/nguyendinhquy/NT140`
- **Branch / Base checkpoint:** `feature/dquy-section4-behavioral` @ `609a611e3e064387f2856630a20f4b30e78806df`
- **PR #17 reference audited (read-only):** `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033`
- **Audited configuration:** `configs/behavioral_v1.json` (`behavioral-v1`, SHA-256 `367cabd155d629dc798fb3777479c1c8e04ed514ac31e51999ebef780577fa7e`)
- **Final acceptance decision:** **`ACCEPTED_WITH_LIMITATIONS`**

> This audit performs offline defensive verification only. No thresholds were tuned, no detector logic or historical baselines were modified, no malware was executed, and no commits, pushes, or merges were performed. Precision, Recall, F1, FPR, and confirmed malicious/benign verdicts are intentionally omitted because independent unit-level ground truth is not yet certified.

---

## 1. Change Inventory and Baseline Preservation

The local working tree contains **34 new intent-to-add (`A`) Section 4 files** (+4,109 lines, 0 modifications to tracked files) matching [IMPLEMENTATION_HANDOFF.md](IMPLEMENTATION_HANDOFF.md):

- **Core implementation (6 files):** `src/behavioral_cli.py`, `src/detection/behavioral/{__init__,common,beaconing,dns_anomaly,outbound_flow}.py`
- **Configuration & helper scripts (3 files):** `configs/behavioral_v1.json`, `scripts/section4_controls.py`, `scripts/section4_summarize.py`
- **Tests (1 file):** `tests/test_section4_behavioral.py` (15 tests)
- **Documentation & hash locks (10 files):** `reports/section4/quy/{README,IMPLEMENTATION_HANDOFF,behavioral_detection_report,detection_gaps,handoff_to_lam,output_schema,reuse_inventory}.md`, `reports/section4/quy/{baseline_sources,config_lock,historical_local_inputs}.sha256`
- **Compact result snapshots (14 files):** `reports/section4/quy/results_v1/*`

**Baseline preservation & hygiene checks:**
- `sha256sum -c reports/section4/quy/config_lock.sha256`: **OK** (1/1).
- `sha256sum -c --quiet reports/section4/quy/baseline_sources.sha256`: **OK** (368/368 pre-change tracked source and report files unchanged, including all Thi, Thương, Lâm, and HTTP detector sources).
- `sha256sum -c --quiet reports/section4/quy/historical_local_inputs.sha256`: **OK** (59/59 local inputs unchanged).
- `sha256sum -c reports/section4/quy/results_v1/support_sources.sha256`: **OK** (2/2).
- `git diff --check` and full text hygiene scan across all 34 new files: **0 trailing whitespace, 0 CRLF, 0 missing EOF newlines, 0 credential/secret hits**.
- **Working-tree note (`AUD-S4-006`):** Four pre-existing unrelated untracked files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`) remain untracked in the workspace; they are excluded from the 34-file change set and must not be swept in during staging. Raw PCAPs, Zeek logs, and full `reports/**/generated/` exports remain ignored by `.gitignore`.

---

## 2. Independent Replay & Cross-Scenario Matrix

Fresh isolated replay executed via:

```bash
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S01 --scenario S04 --scenario S13 \
  --out reports/section4/quy/generated/independent_review
```

All **9 scenario/module runs** completed with exit code `0` (30 s):

| Scenario | Module | Execution Status | Input Rows | Units | Alerts | NO_ALERT | UNKNOWN | Alerted Units |
|---|---|---|---:|---:|---:|---:|---:|---:|
| S01 | `beaconing` (`RULE-004`) | `SUCCESS_WITH_ALERTS` | 31,735 | 6,238 | 2 | 6,236 | 0 | 2 |
| S01 | `dns_anomaly` (`RULE-005`) | `SUCCESS_NO_ALERTS` | 59,413 | 2,935 | 0 | 2,932 | 3 | 0 |
| S01 | `outbound_flow` (`RULE-006..008`) | `SUCCESS_NO_ALERTS` | 31,735 | 16,676 | 0 | 49,972 | 56 | 0 |
| S04 | `beaconing` (`RULE-004`) | `SUCCESS_NO_ALERTS` | 191 | 18 | 0 | 18 | 0 | 0 |
| S04 | `dns_anomaly` (`RULE-005`) | `SUCCESS_NO_ALERTS` | 297 | 1 | 0 | 1 | 0 | 0 |
| S04 | `outbound_flow` (`RULE-006..008`) | `SUCCESS_WITH_ALERTS` | 191 | 28 | 2 | 70 | 12 | 1 |
| S13 | `beaconing` (`RULE-004`) | `SUCCESS_WITH_ALERTS` | 88,048 | 3,217 | 11 | 3,206 | 0 | 11 |
| S13 | `dns_anomaly` (`RULE-005`) | `SUCCESS_NO_ALERTS` | 15,447 | 24 | 0 | 24 | 0 | 0 |
| S13 | `outbound_flow` (`RULE-006..008`) | `SUCCESS_WITH_ALERTS` | 88,048 | 11,475 | 1 | 34,312 | 112 | 1 |
| **Total** | **9 capture runs** | **All succeeded** | — | **40,612** | **16** | **96,771** | **183** | **15** |

**Determinism comparison (`independent_review` vs original `cross-scenario-v1` and `results_v1/`):**
- **27 / 27** module artifacts (`units.csv`, `units.jsonl`, `rule_contracts.json` across S01, S04, S13 × 3 modules): **100% byte-for-byte SHA-256 match**.
- `execution_matrix.csv` and `execution_matrix.json`: **100% byte-for-byte SHA-256 match** against both `cross-scenario-v1` and `results_v1/capture_execution_matrix.{csv,json}`.
- `run_manifest.json`: **100% logical match**; the only difference is the expected output directory prefix (`reports/section4/quy/generated/independent_review/` vs `reports/section4/quy/generated/cross-scenario-v1/`).
- **Synthetic fixture replay** (`scripts.section4_controls` + `src.behavioral_cli --scenario SYNTH --input-kind synthetic` in an isolated scratch directory): generated `conn.log` (`6447a158...`) and `dns.log` (`5269058d...`) matched `generated/synthetic-input-v1/` byte-for-byte, and `execution_matrix.csv` matched `results_v1/synthetic_execution_matrix.csv` with **0 diff** (58 decisions, 4 alerts: 1 `RULE-004`, 1 `RULE-005`, 1 `RULE-007`, 1 `RULE-008`; 0 `UNKNOWN`).

---

## 3. Beaconing Module Audit (`RULE-004`)

- **Grouping & direction:** Fixed half-open 3,600 s UTC epoch windows `[window_start, window_end)` grouped by `(id.orig_h, id.resp_h, id.resp_p, proto)` with `proto ∈ {tcp, udp}` and `id.orig_h ∈ 147.32.0.0/16` (`scoped_originator_to_responder`). Changing originator ports are intentionally merged; reverse traffic is kept separate or excluded if out of CIDR scope.
- **Timestamp & IAT semantics:** `ts` converted to integer microseconds via `round(Decimal(str(ts)) * 1_000_000)`. Missing/invalid `ts` triggers `invalid_identity_rows` and fails the module run with `EXTRACTION_INCOMPLETE` (no silent row dropping). Exact canonical JSON duplicates are deduplicated; distinct rows with equal timestamps contribute to `duplicate_timestamps` (`duplicate_timestamp_fraction > 0.10` or reused UID → `UNCERTAIN_RETRANSMISSION` → `UNKNOWN`). `BURST` (`short_gap_fraction >= 0.60` for positive gaps ≤ 1 s) is cleanly separated from `PERIODIC` (2 `BURST` units in S01, 45 in S13, all `NO_ALERT`).
- **Independent recomputation of all 13 alerts (2 S01, 11 S13):** Every alert was recomputed directly from the referenced raw Zeek `conn.log` lines (`connection_count`, `positive_intervals`, `observation_seconds`, `iat_mean`, `iat_median`, `iat_std_population`, `iat_cv`, `response_fraction`). **Result: 0 / 13 mismatches.**
  - **S01 (2 alerts):**
    1. `147.32.84.165 -> 31.192.109.167:80/tcp` (`2011-08-10T09:00Z`): `n=26`, `med=123.117s`, `cv_pop=0.200083`, `SF:26`. Overlaps 26 `finalcortex.com` streams/HTTP requests (`EVD-011`, `EVD-043`).
    2. `147.32.84.165 -> 98.126.71.122:80/tcp` (`2011-08-10T10:00Z`): `n=10`, `med=293.459s`, `cv_pop=0.132532`, `RSTO:10`. Overlaps 10 `/gen.php` streams/HTTP requests.
  - **S04 (0 alerts):** All 18 units had `connection_count < 10` (`INSUFFICIENT_OBSERVATIONS`; max was 7 connections on `147.32.96.45 -> 147.32.84.165:21/tcp`).
  - **S13 (11 alerts):**
    - 1 window (`2011-08-15T19:00Z`) to `91.220.0.52:80/tcp`: `n=24`, `med=30.213s`, `cv_pop=0.002744`, `SF:24`. Overlaps 24 `/ajax.php` requests (`EVD-035`). Adjacent 18:00Z window (`n=14`) had `cv_pop=3.014252` (`IRREGULAR`).
    - 10 windows (`18:00Z`–`01:00Z`, `03:00Z`–`04:00Z`) to `98.126.71.122:80/tcp`: `n=11..13`, `med≈299–300s`, `cv_pop=0.000364..0.297851`. Overlaps `/gen.php` traffic (`EVD-038`).
- **SD convention & Zeek retry sensitivity (`AUD-S4-003`):** `beaconing.py` explicitly documents and uses population SD (`iat_std_population` via `week3_traffic.stats`, rounded to 6 decimals). Two S13 windows (`2011-08-16T00:00Z`, `cv_pop=0.295158`, and `01:00Z`, `cv_pop=0.297851`) contain 1–2 Zeek `S0` rows (`n=13` Zeek connections vs `12` TShark streams in `network_connections.csv.gz`) and would exceed `0.30` under sample SD (`0.308283`, `0.311095`).
- **Epistemology & controls:** Every candidate retains `verification_status=UNVERIFIED`; periodicity is not asserted as C2. Synthetic fast periodic HTTP (`198.51.100.11:443/tcp`, 2 s IAT) and DNS (`192.0.2.53:53/udp`, 2 s IAT) controls produce `NO_ALERT` (`med=2.0s < 5s`); `UPDATE` (`198.51.100.15:443/tcp`, `n=3`) produces `NO_ALERT` (`INSUFFICIENT_OBSERVATIONS`). As documented in `detection_gaps.md`, real legitimate updaters/health-checks with ≥10 connections/hour and 5–900 s median IAT would still match `RULE-004` and require independent adjudication.

---

## 4. DNS Anomaly Module Audit (`RULE-005`) — Priority

### 4.1 Per-Scenario Accounting & Reason for Zero Alerts

All three inputs are valid Zeek JSON Lines `dns.log` files with `invalid_identity_rows = 0`. Non-port-53 exclusions (`outside_resolver_ports`) are exclusively NetBIOS UDP/137 traffic (`netbios-query` / `netbios-registration`).

| Metric | S01 | S04 | S13 |
|---|---:|---:|---:|
| Input file & format | `scenario-01-neris/zeek/dns.log` (JSONL, legacy lineage) | `scenario-04-rbot/zeek/dns.log` (JSONL, verified sidecars) | `scenario-13-virut/zeek/dns.log` (JSONL, verified sidecars) |
| Input SHA-256 (prefix) | `476e04c1b8ed...` | `be50129c4b10...` | `1f3826ba5c04...` |
| Source records (`input_rows`) | 59,413 | 297 | 15,447 |
| Excluded: outside `resolver_ports=[53]` (all UDP/137) | 296 | 24 | 246 |
| Excluded: outside `147.32.0.0/16` originator scope | 0 | 0 | 1 |
| Exact canonical duplicates removed | 5 | 0 | 0 |
| Rejected / invalid identity rows | 0 | 0 | 0 |
| Retained `dns_log_records` | 59,112 | 273 | 15,200 |
| Query-bearing observations (`query_count`) | 58,483 | 273 | 15,183 |
| `queryless_records` (absent/empty `query`) | 629 (629 missing `query`, 629 with rcode) | 0 | 17 (9 missing `query`, 8 empty `""`, 13 with rcode) |
| Evaluated units (`time_window`) | 2,935 | 1 | 24 |
| Decisions (`ALERT` / `NO_ALERT` / `UNKNOWN`) | 0 / 2,932 / 3 | 0 / 1 / 0 | 0 / 24 / 0 |
| `known_rcode_queries` / `unknown_rcode_queries` | 25,517 / 32,966 | 64 / 209 | 7,511 / 7,672 |
| `nxdomain_count` (overall % of known rcodes) | 330 (1.29%) | 0 (0.00%) | 128 (1.70%) |
| `repeated_transaction_key_observations` | 29,223 | 231 | 7,663 |
| Units passing `q >= 20` & `distinct >= 10` | 190 | 0 (`distinct=2`) | 17 |
| Max `long_high_entropy_name_fraction` (among `q>=20, dist>=10`) | 0.0667 (threshold 0.50) | N/A (0 of 2) | 0.0132 (threshold 0.50) |
| Max `nxdomain_rate` (among `q>=20, dist>=10`) | 0.1818 (threshold 0.50) | N/A (0.0000) | 0.0582 (threshold 0.50) |
| Units with `rcode_coverage >= 0.70` (among `q>=20, dist>=10`) | **0 / 190** (max 0.5000) | **0 / 0** (unit is 0.2344) | **0 / 17** (max 0.5000) |

**Conclusion on zero alerts:** Zero alerts on S01, S04, and S13 represent **valid evaluation with genuinely no qualifying `RULE-005` candidates**, NOT parser failures, empty populations, or overly broad exclusions:
- **S01:** 2,742 units fell below minimum volume/diversity (`q >= 20, distinct >= 10`), 3 single-record queryless SERVFAIL units (`192.228.79.{202,203,205}`) were properly marked `UNKNOWN`, and all 190 high-volume units had `long_high_entropy_name_fraction <= 0.0667` (only 11 of 7,212 unique names across the entire capture had a ≥20-char, ≥3.5-bit label, all readable multi-word domains).
- **S04:** Only 1 unit (`147.32.84.165 -> 147.32.80.9:53/udp`) with 2 distinct names (`irc.freenode.net` ×266, `dl.javafx.com` ×7; agreeing closely with Thương's deduplicated `dns_findings.csv` counts of 265 and 7), 0 suspicious labels, and 0 NXDOMAINs.
- **S13:** 7 units below minimum volume/diversity; all 17 high-volume units had `long_high_entropy_name_fraction <= 0.0132` (10 of 1,672 unique names) and `nxdomain_rate <= 0.0582`. `897234kjdsf4523234.com` has label length 18 (<20) and `NOERROR`. Consistent with Thương's `EVD-040`, **S13 fast-flux and malware family remain `UNCONFIRMED`**.

### 4.2 Critical Finding on Bridged-NIC Packet Duplication (`AUD-S4-001`)

Independent raw `dns.log` inspection revealed a major interaction between CTU-13 capture duplication and `min_rcode_coverage = 0.70`:
- Because CTU-13 bridged-NIC PCAPs record duplicate packets ~6–13 µs apart (confirmed in `EVD-040` frames 8/9), Zeek emits **two `dns.log` rows per query** for the vast majority of UDP/53 transactions: one row with `rcode` populated and a second row 6–13 µs later with the identical `(uid, trans_id, query, qtype)` and `rcode=None` (S01: 29,188 size-2 pairs; S13: 7,486 size-2 pairs).
- Because `dns_anomaly.py` computes `rcode_coverage = known_rcode_queries / query_count` over raw retained rows rather than transaction-key-deduplicated queries, **`rcode_coverage` is systematically halved to ≤ 0.5000 across all 207 volume-qualifying capture units** (0/190 in S01, 0/1 in S04, 0/17 in S13 achieve `>= 0.70`; only 1 single-query TCP/53 unit in S13 reached `1.0`).
- **Impact:** Although this did **not** affect S01, S04, or S13 (which fail both lexical and NXDOMAIN thresholds independently), **`RULE-005` could never emit `ALERT` (only `UNKNOWN`) on a bridged-NIC capture even if a real high-NXDOMAIN DGA/tunneling campaign were present**. Synthetic controls (`DNS_SIGNAL` ALERT, `CDN` NO_ALERT, `FAST_DNS` NO_ALERT) emit one row per transaction (`rcode_coverage=1.0`) and therefore did not expose this interaction.

**Feature arithmetic & controls:** Independent recomputation of `query_count`, `distinct_query_names`, `distinct_names_with_long_high_entropy_label` (per dot-separated label using `scripts.forensics_extract.entropy`), `known_rcode_queries`, and `nxdomain_count` on S04, S13 19:00Z, and all 3 SYNTH units yielded **0 discrepancies**. `nxdomain_rate` properly divides by `known_rcode_queries` only (missing responses do not inflate failure rate).

---

## 5. Outbound Flow Module Audit (`RULE-006`, `RULE-007`, `RULE-008`)

- **Direction & measurement separation:** Strictly directional (`scoped_originator_to_responder`), 60 s fixed UTC start-time buckets (`[start, end)`). Payload bytes (`orig_bytes`, `resp_bytes`), IP-layer bytes (`orig_ip_bytes`, `resp_ip_bytes`), packet counts (`orig_pkts`, `resp_pkts`), connection counts (`connection_count`), and durations (`duration_*`) are never mixed; missing/invalid values are counted per field and emit `UNKNOWN` when coverage prevents a sound decision (S01: 28 `RULE-006` + 28 `RULE-008` `UNKNOWN`; S04: 6 + 6; S13: 56 + 56).
- **Independent recomputation of all 3 outbound alerts:** **0 / 3 mismatches** against raw Zeek `conn.log` rows.
  - **S04 `RULE-006` & `RULE-007` (2 rule hits on 1 shared detection unit):**
    - Both alerts share identical `unit_id = U-91f2aaabcf0199960e2a8caee83709ca722a7ba3de123d9d4aa35f386d3c8008`, directed tuple `147.32.84.165 -> 147.32.96.69:161/udp`, window `[2011-08-15T10:32:00Z, 10:33:00Z)`, and single source record `conn.log` line 176 (`uid=CQOg4vtNS3OsZ5uc1`, `id.orig_p=1043`, `ts=1313404357.252098`, `duration=1134.477642s`, `orig_bytes=172,307,588`, `orig_ip_bytes=175,533,692`, `orig_pkts=115,218`, `resp_pkts=0`, mean `101.560397` orig pkts/s).
    - **Independent packet & forensic verification:** Exact 5-tuple and microsecond start-time match (`2011-08-15T10:32:37.252098Z`) to Thương's `S04-UDP8` (`analysis/network-forensics/S04/network_connections.csv`, `first_frame=451`, `packets=115,274` reassembled datagrams) and `EVD-028` (`flood_candidates.csv`: `255,277` IP packets including fragments, peak `252` IP pkts/s). Independent TShark read of `botnet-capture-20110815-rbot-dos.pcap` confirmed frame 449 (`10:32:37.251918Z`, `frag_offset=0`), frame 451 (`10:32:37.252098Z`, `1043 -> 161`, `frag_offset=185`), and frame 256169 (`10:51:32.188977Z`). Connection count (`1`), Zeek packet count (`115,218`), reassembled datagram count (`115,274`), and IP fragment count (`255,277`) are properly kept distinct; **target impact and exfiltration remain unmeasured/UNVERIFIED**.
  - **S13 `RULE-008` (1 alert):**
    - `147.32.84.165 -> 212.117.171.138:65500/tcp`, `[2011-08-15T19:09:00Z, 19:10:00Z)`, `connection_count=28`, `orig_bytes_sum=1,263,361`, `resp_bytes_sum=94,465`, `outbound_payload_fraction=0.930429`, `threshold_transfer_count=9`. Matches 28 TCP stream starts in `analysis/network-forensics/S13/network_connections.csv.gz` (`S13-TCP16212` etc.) on the SOCKS5 proxy endpoint (`EVD-032`, `EVD-034`, `EVD-039`). Proxy relay is evidence-supported context; **exfiltration remains `UNVERIFIED`**.
- **Synthetic controls:** `FLOOD` (`198.51.100.12:123/udp`) triggers `RULE-007` only; `UPLOAD` (`198.51.100.13:443/tcp`) triggers `RULE-008` only; responder-heavy `DOWNLOAD` (50 MiB inbound), `UPDATE` (3 × 8 MiB inbound), and `FAST_DNS` produce `NO_ALERT` across all three rules.
- **Minor edge case (`AUD-S4-004`):** In `outbound_flow.py` line 57, `RULE-007` marks `unknown_flood += 1` when `resp_pkts` is missing even if `packets / duration < min_flood_packets_per_second` already disqualifies the row (0 occurrences in all runs).

---

## 6. Output Contract, PR #17 Readiness & Provenance

### 6.1 Independent PR #17 Validator Reproduction

Loaded `scripts/lam_evaluation.py` directly from read-only commit `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` (without merging or modifying Lâm's files) and validated all generated `rule_contracts.json` and `units.csv` exports via `validate_rules()` and `validate_row()` with `ground_truth_label="UNKNOWN"` and `independent_verification="UNVERIFIED"`:

- **Capture decisions accepted:** **96,970** (`S01`: 59,201; `S04`: 103; `S13`: 37,666) across 40,612 populated units (`16 ALERT`, `96,771 NO_ALERT`, `183 UNKNOWN`).
- **Synthetic decisions accepted:** **58** (`SYNTH`: 7 + 3 + 48) across 26 units (`4 ALERT`, `54 NO_ALERT`, `0 UNKNOWN`).
- **Grand total accepted:** **97,028 / 97,028** decisions.
- **Uniqueness & parity:** Every module has exact row-count parity between `units.jsonl` and `units.csv`, `len(decisions) == len(units) * len(rules)`, **96,970 unique `event_id`s** in capture runs, **58 unique `event_id`s** in synthetic runs, and **0 cross-run `event_id` collisions**. Every non-ALERT row has `alert_id = None` (JSONL) / `""` (CSV), all numeric features are finite, and all `UNKNOWN`/`UNVERIFIED` rows remain un-scored (`verdict="UNKNOWN"`).
- **Zero label/IOC leakage:** Keyword and code inspection of `src/behavioral_cli.py` and `src/detection/behavioral/*.py` confirmed zero references to `infected`, IOC lists, ground-truth labels, or `binetflow`.
- **Contract caveats (`AUD-S4-002`, `AUD-S4-005`):**
  1. `originator_networks` is hashed inside `rule_lock_id`, causing CTU (`["147.32.0.0/16"]`) and synthetic/external runs (`[]` or other CIDRs) to produce different `lock_id`s for the same `rule_id`. Because PR #17 enforces one contract per `rule_id` per config, combining cohorts with different subnets in one `lam_evaluation.py` run requires separate configs or derivative rule IDs/contracts.
  2. `REQUIRED_FEATURES` declares only 2 fields per module (minimizing PR #17's explicit type checks, though full JSON equality is still enforced via `canonical_hash`).

### 6.2 Provenance & Missing-Input Handling

- `TZ=UTC capinfos -M -c -a -e data/raw/*/pcap/*.pcap` independently confirmed packet counts and exact UTC start/end bounds for S01 (323,154 frames), S04 (256,712 frames), and S13 (440,625 frames), matching `behavioral_detection_report.md` and `configs/scenarios.json`.
- **Verified vs source-reported lineage:** S04 and S13 have verified PCAP hashes AND matching Zeek sidecars (`extraction_complete.txt`, `pcap.sha256`, `capture_info.txt`, `zeek_version.txt`). S01 has a verified PCAP hash and bounded log times, but lacks Zeek sidecars (properly documented as source-reported legacy extraction).
- **Missing/malformed inputs:** Verified via `tests/test_section4_behavioral.py` (`test_missing_malformed_unsupported_or_unreadable_input`): missing log emits `INPUT_MISSING` (exit code 1, `alerts=None`), malformed/empty logs emit `EXTRACTION_INCOMPLETE` (exit code 1), ICMP-only emits `NOT_APPLICABLE` (exit code 0), unreadable directory emits `EXECUTION_FAILED` (exit code 1).
- **Remaining unavailable inputs:** Full S13 Argus (`capture20110815-3.binetflow`), S04 ICMP PCAP (`botnet-capture-20110815-rbot-dos-icmp.pcap`), independently adjudicated real benign controls, certified positive/negative universes, and independent hold-out captures remain unavailable.

---

## 7. Regression Verification & Full Test Suite

- **Full test suite (`env -u PYTHONPATH .venv/bin/python -m pytest -q`):** **267 passed, 13 subtests passed** in 25.43 s (252 pre-implementation baseline + 15 new Section 4 tests).
- **Focused suite (`pytest -v tests/test_section4_behavioral.py`):** **15 passed** in 0.35 s.
- **Historical HTTP regression (`src.analysis.week3_detection` replayed into scratch):** Exact byte-for-byte match against `results_v1/http_baseline_regression.csv` and `results_v1/http_experimental_regression.csv`:
  - **S01:** T1571 = 52, T1071.001 R2-v1 = 69 / R2-v2 = 83, T1105 = 16 (alignment `ASSOCIATED_FOR_REVIEW`).
  - **S04:** `NOT_APPLICABLE` (0 HTTP transactions).
  - **S13:** T1571 = 87, T1071.001 R2-v1 = 45 / R2-v2 = 57, T1105 = 20 (alignment `INPUT_MISSING`).
- **Forensic evidence mapping (`results_v1/evidence_review.csv`):** All **16 / 16** alert rows independently matched against `analysis/network-forensics/{S01,S04,S13}/{network_connections.csv(.gz),http_requests.csv}` with 100% parity on stream counts, HTTP counts, sample stream IDs, and sample frame numbers.

---

## 8. Final Acceptance Decision

**Decision: `ACCEPTED_WITH_LIMITATIONS`**

The frozen `behavioral-v1` Section 4 implementation is deterministic, reproducible, baseline-preserving, forensically traceable, and PR #17 adapter-compatible on the current S01/S04/S13 captures and synthetic fixtures, with zero arithmetic defects and zero truth fabrication. Acceptance carries explicit limitations documented in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md):

1. **`AUD-S4-001` (High — Future Capture Limitation):** Bridged-NIC duplicate DNS packets cap `rcode_coverage` at `≤ 0.50` across all 207 volume-qualifying capture units; while this did not alter any S01/S04/S13 decision, `RULE-005` cannot fire `ALERT` on bridged-NIC DGA captures until transaction-key deduplication or coverage handling is revised in a future `behavioral-v2`.
2. **`AUD-S4-002` (Medium — Cross-Subnet PR #17 Integration):** Hashing `originator_networks` into `rule_lock_id` requires separate rule contracts/configs when evaluating cohorts with different source CIDRs in PR #17.
3. **`AUD-S4-L01`–`L03` (Data & Evaluation Limitations):** S01 legacy extraction lacks sidecars; full S13 Argus, S04 ICMP PCAP, real benign controls, hold-out captures, and independent unit-level adjudication remain outstanding before any performance metric (Precision/Recall/F1/FPR) can be reported.
