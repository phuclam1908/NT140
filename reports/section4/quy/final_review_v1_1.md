# NT140 — Final Focused Independent Review of Behavioral-v1.1

- **Review date:** 2026-12-09 (UTC)
- **Workspace:** `/home/nguyendinhquy/NT140`
- **Branch / Base checkpoint:** `feature/dquy-section4-behavioral` @ `609a611e3e064387f2856630a20f4b30e78806df`
- **PR #17 evaluator verified (unmodified, read-only):** `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` (`scripts/lam_evaluation.py` SHA-256 `b3a3370f4f6512d822b3c1c7b3c55602ce40982e0c5c52a89da4f1935f8c86ae`)
- **Reviewed configuration:** [behavioral_v1_1.json](../../../configs/behavioral_v1_1.json) (`behavioral-v1.1`, SHA-256 `0a488ba90d6b82d57ce33f7bb776b95b60a7e6d9491e3609979eb202f15e5e84`)
- **Preserved v1 configuration:** [behavioral_v1.json](../../../configs/behavioral_v1.json) (`behavioral-v1`, SHA-256 `367cabd155d629dc798fb3777479c1c8e04ed514ac31e51999ebef780577fa7e`)
- **Final acceptance decision:** **`ACCEPTED_WITH_LIMITATIONS`**

> This final focused review performed offline defensive verification only. No detector logic, thresholds, Lâm's PR #17 evaluator, or historical artifacts were modified; no malware was executed or attack traffic generated; and no Git commits, pushes, merges, or PRs were created. Precision, Recall, F1, and FPR remain `N/A` (`BLOCKED_BY_DATA`) pending independent Section 5 unit-level adjudication and certified universes.

---

## 1. Final Acceptance Decision and Scope Verification

**Decision: `ACCEPTED_WITH_LIMITATIONS`**

Codex's focused `behavioral-v1.1` follow-up cleanly resolves the two targeted technical audit findings (**`AUD-S4-001`** and **`AUD-S4-002`**) and maintains strict working-tree separation (**`AUD-S4-006`**), with zero regressions and complete historical preservation. The decision remains `ACCEPTED_WITH_LIMITATIONS` (rather than unconditional `ACCEPTED`) solely because the previously accepted minor implementation/schema caveats (`AUD-S4-003`–`AUD-S4-005`), S01 legacy extraction lineage (`AUD-S4-L01`), unavailable external datasets (`AUD-S4-L02`), uncertified ground truth (`AUD-S4-L03`), and the conservative boundaries of log-only DNS association and single-scope PR #17 configs remain explicitly in effect and must be carried transparently into publication and Section 5.

### Change Scope Audit (All 52 Local Section 4 Files)

Comparison against base commit `609a611e3e064387f2856630a20f4b30e78806df` and the preserved v1 source snapshot (`generated/accepted-v1-source/`) confirmed all **52** intent-to-add (` A`) Section 4 files remain strictly within assigned Section 4 scope (`configs/behavioral_v1*.json`, `src/behavioral_cli.py`, `src/detection/behavioral/*`, `scripts/section4_*.py`, `tests/test_section4_behavioral.py`, `reports/section4/quy/*`):

- **Unchanged from `behavioral-v1` (7 code/config/script files):** `configs/behavioral_v1.json`, `scripts/section4_controls.py`, `scripts/section4_summarize.py`, `src/detection/behavioral/__init__.py`, `src/detection/behavioral/beaconing.py`, `src/detection/behavioral/common.py`, `src/detection/behavioral/outbound_flow.py` — plus all 22 preserved `reports/section4/quy/` v1 docs, checksums, and `results_v1/` snapshots.
- **Modified from `behavioral-v1` (5 files):**
  - [dns_anomaly.py](../../../src/detection/behavioral/dns_anomaly.py): conservative isolated UDP duplicate-like pair normalization (`<= 20 µs`), strict numeric/name `rcode` conflict checking, ambiguous-cluster and incomplete-identity reporting.
  - [behavioral_cli.py](../../../src/behavioral_cli.py): default config set to `configs/behavioral_v1_1.json`, `feature_schema_version = "section4-dns-v1.1"` when `duplicate_pair_max_gap_microseconds` is configured (preserving `"section4-v1"` for `behavioral_v1.json`), and passing `evidence` to `dns_anomaly.analyze()` so both source lines and association metadata are exported.
  - [test_section4_behavioral.py](../../../tests/test_section4_behavioral.py): 11 new focused regressions (26 total).
  - [handoff_to_lam.md](handoff_to_lam.md) and [IMPLEMENTATION_HANDOFF.md](IMPLEMENTATION_HANDOFF.md): prepended v1.1 handoff sections while preserving the original v1 sections verbatim.
- **Added in `behavioral-v1.1` (18 files):** [behavioral_v1_1.json](../../../configs/behavioral_v1_1.json), [review_resolution.md](review_resolution.md), [accepted_v1_snapshot.sha256](accepted_v1_snapshot.sha256), and 15 compact artifacts in [results_v1_1/](results_v1_1/).
- **Configuration diff check:** `configs/behavioral_v1_1.json` differs from `configs/behavioral_v1.json` **only** in `"version": "behavioral-v1.1"` and `"duplicate_pair_max_gap_microseconds": 20` inside `dns_anomaly`. All detection thresholds across all three modules are 100% identical.
- **Untracked files:** The 3 prior independent audit documents (`REVIEW_FINDINGS.md`, `final_acceptance_checklist.md`, `independent_validation_report.md`) remain byte-identical (verified in `accepted_v1_snapshot.sha256`). The 4 pre-existing unrelated legacy files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`) remain outside the Section 4 diff. Staged index (`git diff --cached`) is empty.

---

## 2. Finding-by-Finding Resolution Table

| Finding | Original Severity | Proposed Status | Independent Review Verdict | Verified Evidence & Remaining Boundaries |
|---|---|---|---|---|
| **AUD-S4-001** | High | `RESOLVED` | **CONFIRMED RESOLVED** | Conservative isolated UDP pair normalizer (`<= 20 µs`, strict request-field equality, rich-first/sparse-second only, no metadata fabrication) verified independently against raw `dns.log` and Thương's PCAP catalog (19,788/19,788 collapsed pairs = 100% matched to unique catalog primaries with `dup_frames`). Known-rcode parity exact; S13 coverage gate rises `0/17 → 17/17`, S01 rises `0/190 → 16/176` (remaining 160 windows proven 99.5% genuine retries or unanswered pairs). Synthetic bridged-NIC regression recovers `ALERT` (`coverage=1.0`) while remaining isolated from real-world claims. Log-only association remains provisional without packet fingerprints. |
| **AUD-S4-002** | Medium | `RESOLVED` | **CONFIRMED RESOLVED** | Separate scope-specific PR #17 configs (`capture_pr17_config.json` for `147.32.0.0/16`; `synthetic_pr17_config.json` for `[]`) and cohort lists verified via exact unmodified PR #17 `score()` (`b7b4a326...`): **96,970** capture decisions (15 cohorts) and **58** synthetic decisions (5 cohorts) accepted. Mixed-scope combined config and wrong-scope row bindings fail as designed; single-invocation multi-scope limitation explicitly documented in `review_resolution.md` and `handoff_to_lam.md`. |
| **AUD-S4-003** | Low | `ACCEPTED_LIMITATION` | **CONFIRMED ACCEPTED_LIMITATION** | `beaconing.py` unchanged; all 9,473 capture and 7 synthetic beaconing features, thresholds, reasons, and decisions match v1 identically. Borderline S13 `00:00Z`/`01:00Z` population-vs-sample SD windows remain flagged for Section 5 adjudication. |
| **AUD-S4-004** | Low | `ACCEPTED_LIMITATION` | **CONFIRMED ACCEPTED_LIMITATION** | `outbound_flow.py` unchanged; all 84,537 capture and 48 synthetic outbound decisions match v1 identically (0 `RULE-007` `UNKNOWN` rows observed). |
| **AUD-S4-005** | Low | `ACCEPTED_LIMITATION` | **CONFIRMED ACCEPTED_LIMITATION** | Minimal 2-key `REQUIRED_FEATURES` unchanged by design; PR #17 validates those typed fields plus full canonical JSON feature-object equality against `units.csv`. |
| **AUD-S4-006** | Low | `RESOLVED` | **CONFIRMED RESOLVED** | The 4 unrelated untracked workspace files remain outside the 52-file Section 4 diff; staged diff is empty; zero whitespace, CRLF, secret, or raw-data issues across all 52 files. Explicit path staging remains required at commit time. |
| **AUD-S4-L01** | Limitation | `ACCEPTED_LIMITATION` | **CONFIRMED ACCEPTED_LIMITATION** | S01 legacy Zeek extraction lacks completion/PCAP sidecars; local S01 PCAP hash and all 59 historical local inputs pass SHA-256 verification; extraction lineage remains source-reported. |
| **AUD-S4-L02** | Limitation | `BLOCKED_BY_DATA` | **CONFIRMED BLOCKED_BY_DATA** | Full S13 Argus, S04 ICMP PCAP, independent real-world benign controls, and hold-out captures remain unavailable. Synthetic controls validate implementation logic only. |
| **AUD-S4-L03** | Limitation | `BLOCKED_BY_DATA` | **CONFIRMED BLOCKED_BY_DATA** | All 96,970 capture decisions remain `UNVERIFIED`; Precision/Recall/F1/FPR remain `N/A`; C2 attribution, S04 target impact, and S13 exfiltration remain unverified; S13 fast-flux (`EVD-040`) and malware-family attribution remain **`UNCONFIRMED`**. |

---

## 3. AUD-S4-001 Independent DNS Data-Quality Verification

Independent parsing of the raw authorized Zeek `dns.log` files (`S01`, `S04`, `S13`) and `scripts/section4_controls.py` outputs reproduced every reported v1.1 metric with **zero discrepancies**:

| Scenario | Retained `dns_log_records` | Query Obs v1 | Query Obs v1.1 | Collapsed Pairs | Ambiguous Clusters / Rows | Incomplete UDP Identity Rows | Known Rcodes (v1 = v1.1) | NXDOMAIN (v1 = v1.1) | Unknown Rcodes v1 → v1.1 | Qualifying Windows (`q>=20, dist>=10`) Passing Coverage ≥ 0.70 (v1 → v1.1) | Max Qualifying Coverage (v1 → v1.1) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| **S01** | 59,112 | 58,483 | 46,142 | 12,341 | 3,345 / 6,690 | 60 | 25,517 | 330 | 32,966 → 20,625 | 0/190 → **16/176** | 0.5000 → **0.9857** |
| **S04** | 273 | 273 | 272 | 1 | 0 / 0 | 0 | 64 | 0 | 209 → 208 | 0/0 → **0/0** | N/A |
| **S13** | 15,200 | 15,183 | 7,737 | 7,446 | 82 / 164 | 0 | 7,511 | 128 | 7,672 → 226 | 0/17 → **17/17** | 0.5000 → **1.0000** |
| **SYNTH** | 72 | 72 | 72 | 0 | 0 / 0 | 72 | 72 | 24 | 0 → 0 | 2/2 → **2/2** | 1.0000 → **1.0000** |

### Normalization Semantics, Traceability, and Non-Fabrication Audit

- **Defensible observation identity & association:** Normalization operates only on UDP query-bearing standard-opcode records within the same directed UTC window, keyed on `(uid, trans_id, original_query_spelling)`. It requires an isolated size-2 cluster (`len == 2`, chaining gaps `<= 20 µs` so 3+ rapid records are flagged `MULTIPLE_NEARBY_RECORDS`), strictly positive timestamp delta (`0 < Δt <= 20 µs`), complete numeric request identity (`id.orig_p`, `qtype`, `qclass` in `1..65535`), exact equality on all non-reply request fields, a strict-valid `rcode` on the earlier record, and absence of all reply values (`rcode`, `rcode_name`, `rtt`, `answers`, `TTLs`) and affirmative/non-False reply flags (`AA`, `TC`, `RA`, `rejected`) on the later record.
- **Zero metadata fabrication & full source traceability:** Only the shadow record is omitted from normalized query statistics; no fields are copied or synthesized onto any row. Every unit's `evidence_reference.record_lines` retains **both** primary and shadow physical line numbers, while `duplicate_like_pairs`, `ambiguous_duplicate_like_clusters`, and `incomplete_duplicate_identity_lines` record the exact line-level audit trail.
- **Known response-code & NXDOMAIN parity:** Verified **100% invariant** across all scenarios (`S01: 25,517 / 330`, `S04: 64 / 0`, `S13: 7,511 / 128`, `SYNTH: 72 / 24`). Strict numeric-vs-name `rcode` conflict checking prevents contradictory rows from inflating known counts.
- **Representative original records verified:**
  - *Collapsed pairs:* S13 lines `1` & `2` (`uid=Cxsfx84jtvw7xhAF3c`, `trans_id=6734`, `kto.gind.at`, `Δt=9 µs`, `rcode=0` vs `None`); S04 lines `3` & `4` (`uid=C5zfe023ViWfeFjL36`, `trans_id=48976`, `irc.freenode.net`, `Δt=13 µs`, `rcode=0` vs `None`); S01 lines `47440` & `47723` (`uid=CP8UeE2mg0usYIvYpb`, `trans_id=27066`, `ds5314.dedicated.turbodns.co.uk`, `Δt=8 µs`, `rcode=0` vs `None`). Collapsed pair gaps span `1–20 µs` (S01 mode `6–9 µs`; S13 mode `9–11 µs`).
  - *Retained ambiguous clusters:* S01 `3,345` clusters (`3,331` `RESPONSE_PATTERN_UNCERTAIN` — all both-missing-rcode pairs such as lines `6786`/`6787` `kinostan.ru`, `Δt=8 µs`; `14` `EQUAL_TIMESTAMPS` such as lines `45090`/`45499` `v-dosku.ru`, `Δt=0 µs`). S13 `82` clusters (`81` `RESPONSE_PATTERN_UNCERTAIN` both-missing-rcode pairs such as lines `950`/`951` `w.nucleardiscover.com`, `Δt=10 µs`; `1` `EQUAL_TIMESTAMPS` lines `3050`/`3064` `bellsouth.net`, `Δt=0 µs`). S04 `0` clusters.
  - *Retained incomplete UDP identities:* S01 `60` rows missing `qtype`/`qclass` (e.g., line `12442` `ghs.google.com`, `qtype=None, qclass=None`); SYNTH `72` rows omitting `qtype`/`qclass` in `scripts/section4_controls.py`. All retained intact.
- **Independent PCAP forensic cross-check (`dns_queries_full.csv.gz`):** Verified independently that **12,341 / 12,341** S01 pairs, **1 / 1** S04 pair, and **7,446 / 7,446** S13 pairs (**19,788 / 19,788 = 100.0%**) map to a **unique** directed, microsecond-timestamp-matched primary query in Thương's PCAP-derived catalog with `dup_frames` populated (`0` unmatched).

### Why the Remaining 160 S01 Qualifying Windows Do Not Meet the 0.70 Coverage Gate

Across the **160** S01 windows meeting `query_count >= 20` and `distinct_query_names >= 10` with `rcode_coverage < 0.70` (coverage distribution: `138` in `(0.50, 0.70)`, `7` at `0.50`, `10` in `[0.25, 0.50)`, `3` in `(0, 0.25)`, `2` at `0.00`), there are **29,738** normalized query observations (**16,986** known rcode = `57.1%`; **12,752** unknown rcode = `42.9%`). Cross-referencing all 12,752 unknown-rcode rows against raw `dns.log` and Thương's PCAP catalog (`analysis/network-forensics/S01/dns_queries_full.csv.gz`) shows:

1. **Genuine >20 µs UDP retries / separate packets — 10,013 / 12,752 rows (78.5%, primary driver in 154/160 windows):** Confirmed as separate non-duplicate packets (`dup_frames == ""`) in the PCAP catalog (e.g., `ido.tpu.ru` `0x43aa`, frames `195437` and `195917`, `604.9 ms` apart while `rtt=730.3 ms`; `gingerfox.ru` `0x6e4b`, frames `293642` and `293773`, `232.4 ms` apart while `rtt=437.6 ms`). Of these, `9,702` share `(uid, trans_id, query)` with an answered partner separated by tens to hundreds of milliseconds (`p10 = 39.6 ms`, `median = 203.4 ms`, `p90 = 470.8 ms`): Neris's iterative UDP resolver retries before the external authoritative reply returns, so Zeek associates the single reply with the first query and logs the retry without `rcode`. Collapsing these by transaction key alone would erroneously erase real network retries.
2. **Genuinely unanswered queries duplicated on the bridged NIC — 2,680 / 12,752 rows (21.0%, primary driver in 6/160 windows):** Retained as `RESPONSE_PATTERN_UNCERTAIN` ambiguous `<= 20 µs` pairs where **neither** record contains response metadata. This reflects genuine missing replies (timeouts/unresponsive servers) rather than a defect; collapsing both-missing pairs would not add any known rcodes.
3. **Conservative `<= 20 µs` policy boundary tail — 59 / 12,752 rows (0.5%):** Comprises `42` rows (`0.33%`) with partner gaps of `21–982 µs` (duplicate-frame timing jitter above `20 µs`), `9` `EQUAL_TIMESTAMPS` (`0 µs`) rows (`0.07%`), and `8` rows (`0.06%`) with forensic `dup_frames`.

**Distinction between data limitations and defects:** **99.5%** of the uncovered S01 observations stem from legitimate protocol/capture realities (real client retries logged without `rcode` by Zeek, and genuinely unanswered queries), while the remaining **0.5%** reflects an intentionally conservative log-only `<= 20 µs` bound — **not** an implementation defect. Independently, **0 / 176** S01 qualifying windows pass the lexical gate (`max long_high_entropy_name_fraction = 0.0667 < 0.50`), so S01's zero `RULE-005` alerts remain unaffected.

### Targeted Synthetic Bridged-NIC Regression & S13 Attribution Boundary

- `test_dns_isolated_duplicate_like_pairs_restore_coverage_without_filling_rows` in [test_section4_behavioral.py](../../../tests/test_section4_behavioral.py#L101-L123) verifies order-independent recovery from `UNKNOWN` (`rcode_coverage=0.5`, `behavioral_v1.json`) to `ALERT` (`rcode_coverage=1.0`, `query_source_records=48`, `query_count=24`, `known_rcode_queries=24`, `nxdomain_count=24`, `verification_status="UNVERIFIED"`, `event_id` preserved, source sparse row unmutated) under `behavioral_v1_1.json`. It remains strictly inside unit tests and is never blended into capture results or real-world performance claims.
- Consistent with `EVD-040`, **S13 fast-flux and malware-family attribution remain `UNCONFIRMED`**.

---

## 4. AUD-S4-002 Independent PR #17 Evaluator Verification

The exact unmodified `scripts/lam_evaluation.py` from PR #17 commit `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` (SHA-256 `b3a3370f4f6512d822b3c1c7b3c55602ce40982e0c5c52a89da4f1935f8c86ae`) was loaded directly from Git and executed via `score()` and `validate_rules()` against the separate scope-specific configs and cohort files in [results_v1_1/](results_v1_1/):

| Scope | Evaluator Config & Cohorts | `originator_networks` | Cohorts | Decisions Accepted | Scenario Breakdown | Readiness / Truth Status | Precision / Recall / F1 / FPR |
|---|---|---|---:|---:|---|---|---|
| **Capture** | [capture_pr17_config.json](results_v1_1/capture_pr17_config.json) + [capture_pr17_cohorts.json](results_v1_1/capture_pr17_cohorts.json) | `["147.32.0.0/16"]` | 15 | **96,970** | S01: 59,201 · S04: 103 · S13: 37,666 | `BLOCKED_BY_DATA` (`UNKNOWN`) | `N/A` (all 15 cohorts) |
| **Synthetic** | [synthetic_pr17_config.json](results_v1_1/synthetic_pr17_config.json) + [synthetic_pr17_cohorts.json](results_v1_1/synthetic_pr17_cohorts.json) | `[]` | 5 | **58** | SYNTH: 58 | `BLOCKED_BY_DATA` (`UNKNOWN`) | `N/A` (all 5 cohorts) |

Verified invariants:
- **Typed features & canonical integrity:** All 97,028 rows passed PR #17 `feature_schema` type checks, finite-value checks, and full canonical JSON equivalence against `units.csv` at exact `csv_record:N` positions (starting at `2`).
- **Stable IDs, locks & effective config:** 100% unique `event_id`s across both scopes; every `alert_id` matches `A-` + SHA-256 of `[event_id, rule_lock_id]` (blank for `NO_ALERT`/`UNKNOWN`); every rule `lock_id` recomputes cleanly from its canonical contract body; every contract binds `config_sha256 = 0a488ba90d6b82d57ce33f7bb776b95b60a7e6d9491e3609979eb202f15e5e84` (`configs/behavioral_v1_1.json`) and exact dataset/source SHA-256 hashes.
- **Negative contract tests verified:** Combining capture + synthetic rules in one config fails `validate_rules()` with `ValueError: Invalid or duplicate rule contract: RULE-004`; validating a synthetic row under capture rule locks fails `score()` with `ValueError: Rule/config version mismatch`.
- **Mixed-scope limitation documented:** Explicitly recorded in [review_resolution.md](review_resolution.md#L8) (and line 49) and [handoff_to_lam.md](handoff_to_lam.md#L5): evaluating differing CIDR scopes in a single PR #17 invocation requires prior agreement with Lâm on distinct evaluator-facing rule IDs or an explicit scope-binding interface.

---

## 5. Independent Isolated Replay & Decision Distribution Comparison

Fresh isolated replays of `src.behavioral_cli` (`--config configs/behavioral_v1_1.json`) on `S01`, `S04`, `S13` and `scripts.section4_controls` + `SYNTH` were executed in an isolated scratch directory outside the repository (`exit 0` for all commands).

### Deterministic Parity Results

- **Captures (`S01`, `S04`, `S13`):** **27 / 27** module files (`units.csv`, `units.jsonl`, `rule_contracts.json`) matched `reports/section4/quy/generated/cross-scenario-v1.1/` **100% byte-for-byte**. Both `execution_matrix.csv` and `execution_matrix.json` matched `generated/cross-scenario-v1.1/`, `results_v1_1/`, and `results_v1/` **100% byte-for-byte**.
- **Synthetic (`SYNTH`):** Replayed `conn.log` and `dns.log` matched `generated/synthetic-input-v1.1/` and `generated/synthetic-input-v1/` **100% byte-for-byte**; all **3 / 3** `rule_contracts.json` and `execution_matrix.{csv,json}` matched **100% byte-for-byte**; all **58** decision rows matched **100% logically** (differing only in the isolated scratch `evidence_reference.input_path`).

### Full Decision Distribution (`Units / ALERT / NO_ALERT / UNKNOWN`)

| Scenario | Beaconing (`RULE-004`) | DNS Anomaly (`RULE-005`) | Outbound Flow (`RULE-006 / RULE-007 / RULE-008`) | Observed Alerts (`B / D / O`) |
|---|---|---|---|---|
| **S01** | 6,238 / 2 / 6,236 / 0 | 2,935 / 0 / 2,932 / 3 | 16,676 / 0 / 49,972 / 56 (`R6`: 0/16,648/28; `R7`: 0/16,676/0; `R8`: 0/16,648/28) | **2 / 0 / 0** |
| **S04** | 18 / 0 / 18 / 0 | 1 / 0 / 1 / 0 | 28 / 2 / 70 / 12 (`R6`: 1/21/6; `R7`: 1/27/0; `R8`: 0/22/6) | **0 / 0 / 2** |
| **S13** | 3,217 / 11 / 3,206 / 0 | 24 / 0 / 24 / 0 | 11,475 / 1 / 34,312 / 112 (`R6`: 0/11,419/56; `R7`: 0/11,475/0; `R8`: 1/11,418/56) | **11 / 0 / 1** |
| **SYNTH** | 7 / 1 / 6 / 0 | 3 / 1 / 2 / 0 | 16 / 2 / 46 / 0 (`R6`: 0/16/0; `R7`: 1/15/0; `R8`: 1/15/0) | **1 / 1 / 2** |

### Row-by-Row Parity Against Original `behavioral-v1`

- **Beaconing & Outbound Flow:** **100% identical** across every single unit (all `9,473` capture + `7` synthetic beaconing decisions and all `84,537` capture + `48` synthetic outbound decisions): identical `unit_id`, `event_id`, `features`, `thresholds`, `reason`, `alert_status`, and (for captures) `evidence_reference`.
- **DNS Anomaly (`RULE-005`):** **100% identical** `unit_id`, `event_id`, and `ALERT / NO_ALERT / UNKNOWN` distributions across all `2,960` capture and `3` synthetic decisions. Existing feature values changed as expected on **1,315** S01 units, **1** S04 unit, **23** S13 units, and **0** SYNTH units (affecting the 12 count/rate/missing/query-weighted fields derived from the normalized observation population, while `known_rcode_queries`, `nxdomain_count`, `nxdomain_rate`, `distinct_query_names`, `long_high_entropy_name_fraction`, and answer/TTL fields remained invariant). On **14** S01 `NO_ALERT` units whose normalized `query_count` dropped below `20` (accounting for the `190 → 176` eligible-window change), the `NO_ALERT` reason cleanly updated from `"Long/high-entropy labels below threshold"` to `"Query sample or observed name diversity below minimum"`.
- **Expected lock/alert-ID updates:** Because `configs/behavioral_v1_1.json` and `src/behavioral_cli.py` changed, `rule_lock_id` and lock-bound `alert_id` updated deterministically while `event_id` stayed 100% stable for joining v1 and v1.1.

---

## 6. Regression, Historical Integrity, and Hygiene Verification

| Verification Check | Command / Scope | Independent Result |
|---|---|---|
| **Focused behavioral tests** | `env -u PYTHONPATH .venv/bin/python -m pytest -q tests/test_section4_behavioral.py` | **26 passed** (0.13 s) |
| **Full repository test suite** | `env -u PYTHONPATH .venv/bin/python -m pytest -q` | **278 passed, 13 subtests passed** (10.58 s) |
| **Config locks** | `sha256sum -c reports/section4/quy/config_lock.sha256` & `results_v1_1/config_lock.sha256` | **PASS** (2/2 OK) |
| **Preserved v1 snapshot** | `sha256sum -c --quiet reports/section4/quy/accepted_v1_snapshot.sha256` | **PASS** (**159 / 159** entries OK: 12 source/test copies, 30 `cross-scenario-v1`, 56 `http-regression-v1`, 30 `independent_review`, 2 `synthetic-input-v1`, 12 `synthetic-v1`, 14 `results_v1`, 3 audit docs) |
| **Historical sources & reports** | `sha256sum -c --quiet reports/section4/quy/baseline_sources.sha256` | **PASS** (**368 / 368** pre-change tracked files unchanged) |
| **Historical local inputs** | `sha256sum -c --quiet reports/section4/quy/historical_local_inputs.sha256` | **PASS** (**59 / 59** local inputs unchanged) |
| **Support scripts** | `sha256sum -c reports/section4/quy/results_v1/support_sources.sha256` | **PASS** (2/2 OK) |
| **Original v1 reproducibility** | Verified all 9 `results_v1/capture_run_manifest.json` source hashes + `behavioral_v1.json` hash against `accepted-v1-source`; confirmed `independent_review` vs `cross-scenario-v1` 27/27 byte-identical; replayed current CLI with `--config configs/behavioral_v1.json` on S04 confirming exact v1 feature/decision/evidence backward compatibility | **PASS** |
| **HTTP baseline & R2-v2** | Replayed `src.analysis.week3_detection` (`baseline` and `experimental`) on S01/S04/S13 in isolated scratch and compared via `cmp` against `results_v1/http_{baseline,experimental}_regression.csv` | **PASS — BYTE-IDENTICAL** (S01 52/69/16 & 52/83/16; S04 `NOT_APPLICABLE`; S13 87/45/20 & 87/57/20) |
| **Whitespace & publication hygiene** | `git diff --check` + full Python scan across all 52 Section 4 files & 3 audit files | **PASS** (0 trailing whitespace, 0 CRLF, 0 missing EOF newlines, 0 executable bits, 0 credential/secret matches, 0 raw datasets/logs/payloads, 0 out-of-scope files) |

---

## 7. Remaining Scientific and Input Limitations

1. **No independent ground truth or performance metrics (`AUD-S4-L03`):** All 96,970 capture decisions remain `UNVERIFIED`, and Precision, Recall, F1, and FPR remain `N/A` (`BLOCKED_BY_DATA`). Periodicity (`RULE-004`), S04 UDP packet/byte volume (`RULE-006`/`RULE-007` on one shared connection), and S13 asymmetric transfer (`RULE-008`, overlapping SOCKS5 proxy evidence) are candidate review signals, not confirmed C2, target impact, or exfiltration. S13 fast-flux (`EVD-040`) and malware-family attribution remain `UNCONFIRMED`.
2. **Missing external data & controls (`AUD-S4-L02`):** Full S13 Argus (`capture20110815-3.binetflow`), S04 ICMP PCAP, independent real-world benign controls, and hold-out captures are unavailable locally; real-world FPR and generalization remain unmeasured.
3. **S01 legacy extraction provenance (`AUD-S4-L01`):** S01 relies on historical Week 3 Zeek extraction without completion/PCAP sidecar files (lineage remains source-reported, though local PCAP and derived-log hashes match project metadata).
4. **Provisional log-only DNS duplicate policy (`AUD-S4-001` boundary):** Because `dns.log` lacks DNS packet fingerprints, the `<= 20 µs` isolated rich-first pair rule is intentionally conservative; duplicate frames with >20 µs jitter (0.33% of uncovered S01 rows) and both-missing-rcode duplicate pairs remain uncollapsed, and genuine client retries logged without `rcode` by Zeek continue to reduce `rcode_coverage` in S01.
5. **Single-scope PR #17 contract boundary (`AUD-S4-002` boundary):** Differing `originator_networks` CIDRs require separate PR #17 evaluator invocations/configs unless distinct evaluator-facing rule IDs or an updated scope-binding evaluator schema are agreed with Lâm.
6. **Minor accepted behavioral caveats (`AUD-S4-003`, `AUD-S4-004`, `AUD-S4-005`):** Two S13 `RULE-004` windows sit near the `0.30` CV boundary under population-vs-sample SD; `RULE-007` can emit `UNKNOWN` for slow flows with missing `resp_pkts` (0 observed); `REQUIRED_FEATURES` declares 2 keys per rule (supplemented by PR #17's full canonical JSON feature check).

---

## 8. Publication Readiness

**Status: READY FOR SECTION 4 PUBLICATION / PR CREATION AND SECTION 5 HANDOFF (WITH DOCUMENTED LIMITATIONS)**

- **No further detector code, threshold, or configuration changes are required** before publishing Section 4.
- **Staging checklist for publication:** Explicitly stage only the 52 intended Section 4 files (plus approved independent audit reports if desired under `reports/section4/quy/`), leaving the 4 pre-existing unrelated untracked workspace files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`) and all gitignored raw data, Zeek logs, and `reports/section4/quy/generated/` exports outside the commit.
- **Section 5 handoff readiness:** Lâm can directly ingest [capture_pr17_config.json](results_v1_1/capture_pr17_config.json) + [capture_pr17_cohorts.json](results_v1_1/capture_pr17_cohorts.json) (and separately [synthetic_pr17_config.json](results_v1_1/synthetic_pr17_config.json) + [synthetic_pr17_cohorts.json](results_v1_1/synthetic_pr17_cohorts.json)) against the unmodified PR #17 evaluator while independent unit-level adjudication and dataset certification proceed.
