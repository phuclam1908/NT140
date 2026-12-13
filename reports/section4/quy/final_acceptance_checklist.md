# NT140 — Section 4 Final Technical Acceptance Checklist

- **Audit date:** 2026-12-09 (UTC)
- **Branch / Base:** `feature/dquy-section4-behavioral` @ `609a611e3e064387f2856630a20f4b30e78806df`
- **PR #17 reference:** `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033`
- **Final decision:** **`ACCEPTED_WITH_LIMITATIONS`**

| # | Acceptance Criterion | Status | Verified Evidence |
|---|---|---|---|
| 1 | Exact inventory of 34 new Section 4 files verified | **PASS** | `git diff --name-only` lists 34 intent-to-add files matching `IMPLEMENTATION_HANDOFF.md`. |
| 2 | Existing member contributions & HTTP detector sources unchanged | **PASS** | `sha256sum -c reports/section4/quy/baseline_sources.sha256` passed 368/368 files. |
| 3 | Historical HTTP baselines & R2-v2 preserved | **PASS** | Replayed `src.analysis.week3_detection` (baseline & experimental): exact diff-free match to `results_v1/http_{baseline,experimental}_regression.csv` (S01 52/69/16 & 52/83/16; S04 NOT_APPLICABLE; S13 87/45/20 & 87/57/20). |
| 4 | Full test suite passes without regressions | **PASS** | `env -u PYTHONPATH .venv/bin/python -m pytest -q`: **267 passed, 13 subtests passed** (25.43 s); focused `tests/test_section4_behavioral.py`: **15 passed** (0.35 s). |
| 5 | Independent CLI replay across all 9 scenario/module runs | **PASS** | Fresh run in `reports/section4/quy/generated/independent_review`: 9/9 succeeded (S01 2/0/0, S04 0/0/2, S13 11/0/1); **27/27** module CSV/JSONL/contract files and execution matrices byte-for-byte identical to `cross-scenario-v1` and `results_v1/`; `run_manifest.json` differs only in output directory prefix. |
| 6 | Synthetic control fixture & replay determinism | **PASS** | Replayed `scripts.section4_controls` + `src.behavioral_cli` in scratch: identical `conn.log`/`dns.log` SHA-256 and diff-free `synthetic_execution_matrix.csv` (58 decisions, 4 alerts). |
| 7 | Beaconing (`RULE-004`) math, edge cases & evidence audit | **PASS_WITH_NOTE** | 13/13 alerts recomputed from raw `conn.log` with 0 mismatches; periodicity not asserted as C2; burst/retransmission separated; borderline S13 population-vs-sample SD sensitivity noted (`AUD-S4-003`). |
| 8 | DNS anomaly (`RULE-005`) zero-alert root cause & audit | **PASS_WITH_CAVEAT** | Zero alerts on S01/S04/S13 verified valid (0 parser errors; 0 units qualify lexically or by NXDOMAIN; S13 fast-flux & family UNCONFIRMED). **High caveat (`AUD-S4-001`):** bridged-NIC duplicate DNS rows cap `rcode_coverage <= 0.50 < 0.70` across 207/207 volume-qualifying units, blocking `RULE-005` `ALERT` on future bridged-NIC DGA captures. |
| 9 | Outbound flow (`RULE-006..008`) semantics & S04/S13 evidence audit | **PASS_WITH_NOTE** | Bytes, IP bytes, packets, connections, and durations kept strictly separate; 3/3 alerts recomputed with 0 mismatches; S04 `RULE-006`+`RULE-007` confirmed on 1 shared `unit_id` (`conn.log` L176 = `S04-UDP8` = PCAP frame 451 to exact µs); S13 `RULE-008` proxy context preserved with exfiltration `UNVERIFIED`; minor `RULE-007` edge case noted (`AUD-S4-004`). |
| 10 | Forensic evidence cross-check (`results_v1/evidence_review.csv`) | **PASS** | 16/16 alert mappings verified with exact parity against `analysis/network-forensics/{S01,S04,S13}` stream and HTTP CSVs. |
| 11 | PR #17 contract & validator acceptance (`b7b4a326...`) | **PASS_WITH_CAVEAT** | `validate_rules()` and `validate_row()` accepted all **97,028** decisions (96,970 capture + 58 synthetic), 100% unique `event_id`s, finite typed features, `UNKNOWN`/`UNVERIFIED` preserved. **Medium caveat (`AUD-S4-002`):** `originator_networks` inside `rule_lock_id` separates lock IDs across different CIDR scopes; minimal `REQUIRED_FEATURES` noted (`AUD-S4-005`). |
| 12 | No label/IOC leakage into detector features | **PASS** | Confirmed zero use of `infected`, IOCs, CTU labels, or `binetflow` in `src/behavioral_cli.py` or `src/detection/behavioral/*`. |
| 13 | Provenance, config freeze, & missing-input status handling | **PASS_WITH_LIMITATION** | `config_lock.sha256`, `historical_local_inputs.sha256`, `capinfos` UTC bounds verified; S04/S13 sidecars verified; S01 legacy lineage accurately marked source-reported (`AUD-S4-L01`); missing/malformed inputs emit `INPUT_MISSING`/`EXTRACTION_INCOMPLETE` (exit 1). |
| 14 | Source hygiene & publication scope | **PASS_WITH_NOTE** | `git diff --check` clean; 0 whitespace/CRLF/secret issues in 34 new files; raw data/logs/generated outputs ignored; 4 pre-existing unrelated untracked files must remain excluded when staging (`AUD-S4-006`). |
| 15 | Performance metrics & scientific validation boundaries | **BLOCKED_BY_DATA** | Appropriately un-scored: no Precision/Recall/F1/FPR fabricated; missing full S13 Argus, S04 ICMP PCAP, real benign controls, hold-out captures, and independent adjudication (`AUD-S4-L02`, `AUD-S4-L03`). |

## Required Follow-Up Before Section 5 Scoring / Next Version (`behavioral-v2`)

1. **Before committing Section 4:** Stage only the explicit 34 Section 4 files (plus audit deliverables if approved), excluding the 4 unrelated untracked workspace files (`AUD-S4-006`).
2. **For Section 5 PR #17 integration (`behavioral-v1`):** Register S01/S04/S13 (`147.32.0.0/16`) cohorts as `development` with `UNVERIFIED` truth; keep synthetic (`SYNTH`) and any future different-CIDR external cohorts under separate rule contracts/configs unless `originator_networks` is moved out of `rule_lock_id` (`AUD-S4-002`).
3. **Before evaluating `RULE-005` on bridged-NIC DGA captures (`behavioral-v2`):** Deduplicate bridged-NIC microsecond Zeek DNS query pairs (or compute transaction-key-collapsed `rcode_coverage`) so `min_rcode_coverage` is reachable (`AUD-S4-001`).
4. **Before claiming any Precision/Recall/F1/FPR:** Complete independent unit-level adjudication with Thi/Thương/Lâm, certify alert/positive/negative universes, and acquire independent benign and hold-out captures (`AUD-S4-L02`, `AUD-S4-L03`).
