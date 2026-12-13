# NT140 — Section 4 Independent Audit Review Findings

- **Audit date:** 2026-12-09 (UTC)
- **Branch / Base:** `feature/dquy-section4-behavioral` @ `609a611e3e064387f2856630a20f4b30e78806df`
- **PR #17 reference:** `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033`
- **Overall decision:** `ACCEPTED_WITH_LIMITATIONS`

Findings are separated into **Section A (Implementation & Integration Findings)** and **Section B (Unavoidable Data & Evaluation Limitations)**.

---

## Section A — Implementation & Integration Findings

### AUD-S4-001 — Bridged-NIC duplicate DNS packets halve `rcode_coverage` to ≤ 0.50, making `RULE-005` unreachable on bridged-NIC captures

- **Category:** Implementation / Capture-Artifact Interaction
- **Severity:** **High** (No impact on S01/S04/S13 current decisions; blocks `RULE-005` `ALERT` on any bridged-NIC DGA/tunneling capture)
- **Affected files:**
  - `src/detection/behavioral/dns_anomaly.py` (lines 52–59, 91, 121–122)
  - `src/detection/behavioral/common.py` (lines 132, 141–145)
  - `configs/behavioral_v1.json` (line 22: `"min_rcode_coverage": 0.7`)
- **Observed evidence:**
  - CTU-13 PCAPs contain bridged-NIC duplicate packets ~6–13 µs apart (e.g., S13 `EVD-040` frames 8 and 9). Zeek logs the first query paired with its response (`rcode` present) and logs the second duplicate query 6–13 µs later with identical `(uid, trans_id, query, qtype)` and `rcode=None`.
  - Raw `dns.log` inspection shows 29,188 size-2 transaction-key pairs in S01 (`repeated_transaction_key_observations = 29,223`) and 7,486 size-2 pairs in S13 (`repeated_transaction_key_observations = 7,663`).
  - Because `common.py` only deduplicates exact canonical JSON rows (which differ in `ts` and `rcode`) and `dns_anomaly.py` computes `rcode_coverage = known_rcode_queries / query_count` over raw retained rows, **0 / 190** volume-qualifying units (`q >= 20, distinct >= 10`) in S01, **0 / 1** in S04, and **0 / 17** in S13 reach `rcode_coverage >= 0.70` (maximum is exactly `0.5000`).
  - On S01, S04, and S13 specifically, zero alerts are still independently justified because 0 units pass `long_high_entropy_name_fraction >= 0.50` (max 0.0667 in S01, 0.0 in S04, 0.0132 in S13) and 0 volume-qualifying units pass `nxdomain_rate >= 0.50` (max 0.1818 in S01, 0.0 in S04, 0.0582 in S13).
- **Reproduction steps:**
  1. Run `src.behavioral_cli` on S01/S04/S13 and inspect `units.jsonl` for `dns_anomaly`.
  2. Filter units with `query_count >= 20` and `distinct_query_names >= 10`; compute `max(rcode_coverage)` → `0.5` in S01 and S13.
  3. Inspect `data/processed/scenario-13-virut/zeek/dns.log` lines for `uid="Cxsfx84jtvw7xhAF3c"`, `trans_id=6734`: two rows 9 µs apart (`1313421536.012878` with `rcode=0`, `1313421536.012887` with `rcode=None`).
- **Impact:**
  - `query_count` and `queries_per_minute` are inflated ~2× on bridged-NIC captures.
  - On any bridged-NIC capture containing genuine DGA or DNS tunneling (even with 100% resolver NXDOMAIN replies), `RULE-005` will downgrade qualifying units to `UNKNOWN` rather than `ALERT` because `0.50 < 0.70`.
  - Synthetic fixtures (`scripts/section4_controls.py`) emit one row per query (`rcode_coverage = 1.0`), so tests did not catch this behavior.
- **Recommended correction:** Preserve frozen `behavioral-v1` for current S01/S04/S13 records. In a future `behavioral-v2` release, collapse same-`(uid, trans_id, qtype, query)` microsecond duplicate pairs (or compute `rcode_coverage` over distinct transaction keys when `uid`/`trans_id` are present) and add a bridged-NIC duplicate-query regression test.

---

### AUD-S4-002 — Embedding scenario-specific `originator_networks` inside `rule_lock_id` prevents sharing one `rule_id` across differently-addressed cohorts in PR #17

- **Category:** Integration / Output Contract
- **Severity:** **Medium**
- **Affected files:**
  - `src/behavioral_cli.py` (lines 60–66)
  - PR #17 `scripts/lam_evaluation.py` (lines 88, 130)
- **Observed evidence:**
  - `rule_contracts()` includes `"originator_networks": [str(net) for net in networks]` in the `rule` dict before computing `lock_id = digest(rule)`.
  - Capture runs (`147.32.0.0/16`) and synthetic runs (`[]`) therefore emit different `lock_id`s for the same code and `configs/behavioral_v1.json` (e.g., `RULE-004`: `9dd206d2deee...` vs `85c5f37329d1...`).
  - PR #17's `validate_rules()` rejects duplicate `rule_id` entries in a single config, and `validate_row()` requires `row["rule_lock_id"] == rule["lock_id"]`.
- **Reproduction steps:**
  1. Compare `rule_contracts.json` in `generated/independent_review/S01/beaconing/` vs `generated/synthetic-v1/SYNTH/beaconing/`.
  2. Observe identical `parameters` and `sources` but distinct `originator_networks` and `lock_id`.
- **Impact:** All three CTU-13 scenarios share `147.32.0.0/16` and integrate together cleanly in PR #17, and synthetic runs validate cleanly in isolation. However, combining CTU-13 cohorts with synthetic or external benign/hold-out captures using different CIDRs under the same `rule_id` in one `lam_evaluation.py` run will fail contract uniqueness/lock matching.
- **Recommended correction:** For future revisions, move `originator_networks` from the rule lock contract to cohort/dataset metadata (mirroring PR #17's `origin_hosts` on cohorts), or register distinct derivative rule IDs/configs per CIDR scope when running PR #17.

---

### AUD-S4-003 — `beaconing.py` compares 6-decimal rounded IAT stats and exhibits population-vs-sample SD boundary sensitivity on two S13 windows

- **Category:** Implementation / Statistical Boundary Note
- **Severity:** **Low**
- **Affected files:**
  - `src/detection/behavioral/beaconing.py` (lines 30, 47, 55)
  - `src/analysis/week3_traffic.py` (lines 18–23)
- **Observed evidence:**
  - `week3_traffic.stats()` rounds `iat_mean`, `iat_median`, `iat_std_population`, and `iat_cv` to 6 decimal places before `beaconing.py` compares `iat["iat_cv"] > 0.30` and `5 <= iat["iat_median"] <= 900`.
  - Two S13 `98.126.71.122:80/tcp` alerts (`2011-08-16T00:00Z` and `01:00Z`) contain 1–2 Zeek `S0` split/retry rows (`connection_count=13` vs 12 TShark streams in `network_connections.csv.gz`), giving `cv_pop = 0.295158` and `0.297851` (`<= 0.30` under documented population SD), whereas sample SD gives `cv_samp = 0.308283` and `0.311095` (`> 0.30`).
- **Reproduction steps:** Recompute `statistics.pstdev(iats)/statistics.mean(iats)` vs `statistics.stdev(iats)/statistics.mean(iats)` on `conn.log` lines referenced by S13 `RULE-004` alerts for `2011-08-16T00:00Z` and `01:00Z`.
- **Impact:** No calculation error occurs (population SD is explicitly named `iat_std_population` and matches Week 3). Rounding before comparison does not affect any observed row, but threshold sensitivity near `0.30` should be accounted for during adjudication.
- **Recommended correction:** Document the borderline S13 windows during Section 5 adjudication; in a future refactor, compare unrounded floats before rounding output features.

---

### AUD-S4-004 — `outbound_flow.py` `RULE-007` can classify slow flows with missing `resp_pkts` as `UNKNOWN` instead of `NO_ALERT`

- **Category:** Implementation Edge Case
- **Severity:** **Low**
- **Affected files:** `src/detection/behavioral/outbound_flow.py` (lines 54–61)
- **Observed evidence:** Lines 54–56 skip rows with `packets < 500` or `duration < 1`, then line 57 increments `unknown_flood` if `replies is None` even when both `packets` and `duration` are known and `packets / duration < 100` (which already guarantees the row cannot qualify for `RULE-007`).
- **Reproduction steps:** Inspect lines 54–61 of `src/detection/behavioral/outbound_flow.py` or pass a synthetic record with `orig_pkts=600, duration=60, resp_pkts=None` (`10 pps < 100 pps`) → emits `UNKNOWN` instead of `NO_ALERT`.
- **Impact:** Zero occurrences on S01, S04, S13, or SYNTH (`RULE-007` emitted 0 `UNKNOWN` decisions across all 40,638 units).
- **Recommended correction:** Add `or (packets is not None and duration is not None and packets / duration < params["min_flood_packets_per_second"])` to the early `continue` guard in a future version.

---

### AUD-S4-005 — Minimal `REQUIRED_FEATURES` declaration in `rule_contracts.json`

- **Category:** Schema Validation Coverage
- **Severity:** **Low**
- **Affected files:** `src/detection/behavioral/{beaconing,dns_anomaly,outbound_flow}.py` (lines 10, 11, 14)
- **Observed evidence:** Each module declares only 2 fields in `REQUIRED_FEATURES`, omitting dozens of always-non-null integer/float/string fields (e.g., `observation_seconds`, `positive_intervals`, `dns_log_records`, `nxdomain_count`, `orig_bytes_missing_rows`, `first_observation_utc`, `last_observation_utc`).
- **Reproduction steps:** Inspect `feature_schema` in any generated `rule_contracts.json`.
- **Impact:** Low — PR #17 still verifies full JSON equivalence against `units.csv` via `canonical_hash`, but per-field type enforcement in `validate_row` only checks 2 keys per rule.
- **Recommended correction:** List all guaranteed non-null feature keys in `REQUIRED_FEATURES` in a future schema version.

---

### AUD-S4-006 — Four pre-existing unrelated untracked files present in local working tree

- **Category:** Source & Publication Hygiene
- **Severity:** **Low**
- **Affected files:** `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`
- **Observed evidence:** `git status --porcelain` shows 34 intent-to-add (` A`) Section 4 files plus 4 untracked (`??`) legacy/local files.
- **Reproduction steps:** Run `git status --short`.
- **Impact:** None of the 4 files are part of the Section 4 implementation, and all 34 Section 4 files pass whitespace and secret checks. Risk is accidental staging if `git add -A` is used.
- **Recommended correction:** Stage only explicit Section 4 paths before committing and verify `git diff --cached --name-only`.

---

## Section B — Unavoidable Data & Evaluation Limitations

### AUD-S4-L01 — S01 legacy Zeek extraction lacks completion and PCAP-hash sidecars

- **Category:** Data Provenance Limitation (Not a detector defect)
- **Observed evidence:** S04 and S13 Zeek directories include `extraction_complete.txt`, `pcap.sha256`, `capture_info.txt`, and `zeek_version.txt` matching `configs/scenarios.json`. S01 uses the historical Week 3 Zeek extraction (`sidecars: {}`, `extraction_reported_complete: null`). The local S01 PCAP hash matches `configs/scenarios.json` (`b89cd593...`) and log timestamps lie within PCAP bounds, so provenance is accurately recorded as source-reported legacy lineage.
- **Impact:** S01 extraction lineage cannot be cryptographically bound to a specific Zeek container digest without re-extraction.

### AUD-S4-L02 — Missing external datasets, benign controls, and independent hold-out captures

- **Category:** Dataset Availability Limitation
- **Observed evidence:** Local filesystem search confirmed full S13 Argus (`capture20110815-3.binetflow`) and S04 ICMP PCAP (`botnet-capture-20110815-rbot-dos-icmp.pcap`) are absent. S01, S04, and S13 are familiar development captures; no real adjudicated benign controls with compatible Zeek schema or independent hold-out captures are present.
- **Impact:** Out-of-sample generalization and real-world false-positive rates remain unmeasured. Synthetic controls validate implementation logic only.

### AUD-S4-L03 — All 96,970 capture decisions remain `UNVERIFIED`; attribution and impact remain unconfirmed

- **Category:** Ground-Truth / Epistemological Limitation
- **Observed evidence:** All 16 capture alert rows and 96,954 non-alert/unknown rows carry `verification_status=UNVERIFIED`.
  - Periodicity (`RULE-004`, 13 alerts) does not prove C2.
  - S04 `RULE-006`/`RULE-007` share one UDP connection (`S04-UDP8`, `conn.log` line 176); target impact is unmeasured.
  - S13 `RULE-008` (`212.117.171.138:65500/tcp`) overlaps SOCKS5 proxy evidence (`EVD-032`/`EVD-034`/`EVD-039`); exfiltration remains `UNVERIFIED`.
  - S13 fast-flux (`EVD-040`) and malware family remain `UNCONFIRMED`.
- **Impact:** Precision, Recall, F1, and FPR are `N/A` (`BLOCKED_BY_DATA`) until independent unit-level adjudication and certified alert/positive/negative universes are completed in Section 5.
