# NT140 — Section 5 Evaluation Dataset Independent Acceptance Audit Report

- **Audit date:** 2026-12-14 (UTC)
- **Repository:** `phuclam1908/NT140`
- **Workspace:** `/home/nguyendinhquy/NT140`
- **Branch / Base checkpoint:** `feature/dquy-evaluation-datasets` @ `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`
- **PR #20 reference inspected (read-only):** `origin/feature/lam-independent-s04-review` @ `35b5111b00ac9985750bd8d43981634e9c5e25e5`
- **Audited package:** `reports/evaluation_datasets/quy/` (12 tracked-ready files + ignored `generated/` artifacts + `/tmp/nt140-evaluation-datasets/`)
- **Overall technical acceptance status:** **`ACCEPTED_WITH_LIMITATIONS`**

> This independent audit performs read-only verification and isolated temporary-directory reproduction only. No detector logic, thresholds, feature definitions, evaluator semantics, historical artifacts, package files, or Git history were modified. No malware was executed, no live systems were probed, and no truth labels or performance metrics were fabricated. Technical artifact acceptance is strictly separated from independent ground-truth certification and scientific metric readiness.

---

## Executive Summary — Separate Conclusions

| Dimension | Independent Audit Conclusion | Basis |
|---|---|---|
| **1. Dataset acquisition and integrity** | **VALIDATED (with documented source/storage limitations)** | 25/25 `dataset_manifest.csv` artifacts, 7/7 PCAP binary headers/packet counts/durations, 7/7 offline Zeek 9.0.1 extractions (51/51 logs), and full S13 Argus (`262,668,288` B, `1,925,149` records) independently verified. External raw inputs currently reside in volatile `/tmp/nt140-evaluation-datasets/` (`AUD-S5-001`); S13 Argus and MTA lack provider cryptographic checksums (`AUD-S5-L04`). |
| **2. Frozen detector outputs** | **VALIDATED** | All 4,661 predictions across 12 cohorts (`273` CTU6 P0, `425` Lumma hold-out, `3,963` S01/S13 R2-v2) independently reproduced from unmodified `c29d29a` code/configs with 0 row/feature/status mismatches and byte parity against accepted R2-v2 experimental matrices (`d2481a81...`, `0816bb88...`). |
| **3. Evaluator compatibility** | **VALIDATED** | Unmodified `scripts/lam_evaluation.py` accepted all 12 cohorts / 4,661 rows with 0 byte-parity diffs against stored receipts; all 4,661 labels/verdicts remain `UNKNOWN`, 0 confusion matrices emitted, all metrics `N/A`. Minor metadata notes: `aggregation_scope` wording on relative-clock CTU6 (`AUD-S5-002`) and inherited `base_commit` in generated configs (`AUD-S5-004`). |
| **4. Independent truth readiness** | **BLOCKED_BY_DATA / PENDING_HUMAN_REVIEW** | 4,661/4,661 ground-truth labels remain `UNKNOWN` (`independent_verification=PENDING`). Capture context, source MACs, CTU flow labels, and Lumma packet anchors are properly kept separate from event-level rule truth. |
| **5. Population certification** | **PENDING_HUMAN_REVIEW** | All 12 cohorts achieve `ARTIFACT_CENSUS_VERIFIED` under `nt140-artifact-population-v1` (`independent=false`), but `alert_universe`, `positive_universe`, and `negative_universe` all remain `complete=false` pending independent reviewer certification (Lâm/Thi/Thương). |
| **6. Scientific metric readiness** | **BLOCKED_BY_DATA** | Precision, Recall, F1, and FPR remain `N/A` across all 12 cohorts. Zero alerts and `NO_ALERT` decisions are not converted into `TN`, `FN`, or zero Recall/FPR. |
| **7. Publication and handoff readiness** | **ACCEPTED_WITH_LIMITATIONS** | 12/12 package files pass `SHA256SUMS`, whitespace/LF hygiene, and 22/22 relative link checks; `.gitignore` excludes `reports/**/generated/`, PCAPs, and Argus files. Before commit/PR, exclude the 4 pre-existing unrelated untracked workspace files (`AUD-S5-006`) and package `/tmp/nt140-evaluation-datasets/` + `generated/` into a checksummed external handoff archive (`AUD-S5-001`). |

---

## 1. Inventory, Scope, and Read-Only Protocol/PR #20 Alignment

### 1.1 Working Tree & Package Inventory
- **Tracked file modifications (`git diff --stat c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`):** **0 files changed** (detector logic, thresholds, evaluator, tests, and historical reports completely untouched).
- **Package files under `reports/evaluation_datasets/quy/` (12 tracked-ready files):**
  - `README.md`, `SHA256SUMS`, `capture_inventory.csv`, `cohort_selection.md`, `dataset_manifest.csv`, `evaluation_readiness.md`, `feature_compatibility.csv`, `handoff_to_lam.md`, `labeling_independence_review.md`, `population_inventory.csv`, `reviewer_input_notes.md`, `rule_source_locks.json`, `split_registry.json` (12 content files + `SHA256SUMS` = 13 files total prior to adding this audit's 3 deliverables).
  - `sha256sum -c SHA256SUMS`: **12/12 OK**.
  - `sha256sum -c reports/evaluation_datasets/quy/generated/local-output.sha256`: **169/169 OK**.
- **Ignored generated directory:** `reports/evaluation_datasets/quy/generated/` is ignored by `.gitignore` line 53 (`reports/**/generated/`), confirmed via `git check-ignore -v`.
- **Pre-existing unrelated untracked files (`AUD-S5-006`):** `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md` remain untracked outside the Section 5 package.

### 1.2 Alignment with Lâm's Merged Protocol and PR #20 (Read-Only)
- Inspected `reports/validation/lam/evaluation_protocol.md`, `reports/validation/lam/handoff_to_quy.md`, `reports/validation/lam/behavioral/README.md`, and `origin/feature/lam-independent-s04-review` (`35b5111b00ac9985750bd8d43981634e9c5e25e5`, 17 files, +706 lines) read-only.
- PR #20 registers the 28-window S04 `RULE-006` development review queue, header-only `independent_truth.csv`, 8 priority proposal rows (`review_decisions.csv`), and 497 first-pass unresolved pairs.
- Confirmed zero duplication or overwrite of Lâm's adjudication: Codex's package prepares separate cohorts (`CTU6-BENIGN-1:RULE-006`, `LUMMA-2026-01-31` across 9 rules, and `S01`/`S13` `T1071.001_R2_V2` transaction adapters) with `independent=false` artifact manifests (`nt140-artifact-population-v1`) rather than fabricating `lam-evaluation-population-v1` certifications.

---

## 2. Dataset Integrity and Time Provenance

### 2.1 Official Sources, Checksums, Sizes, and Acquisition Receipts
Independent byte-level verification of all **25 rows** in [dataset_manifest.csv](dataset_manifest.csv) against disk files yielded **0 mismatches**:
- **CTU-IDSEVAL-6 v1 (`doi:10.5281/zenodo.21027042`, CC-BY-4.0, published 2026-06-29):** All 5 Zenodo files (`README.md`, `CTU-IDSEVAL-6-summary.csv`, `labels.zip`, `pcap.zip`, `zeek.zip`) matched local SHA-256, byte sizes, ZIP expanded sizes, acquisition sidecar timestamps (`2026-12-14T01:25:43Z..01:27:15Z`), and provider MD5 checksums. Extracted Malware 1 (`md5:513f54ec...`) and Malware 2 (`sha256:ce9d45d2...`) PCAPs also matched original CTU MCFP capture checksums.
- **MTA Lumma exercise (`2026-01-31-traffic-analysis-exercise.pcap.zip`, published 2026-01-31):** ZIP size (`21,724,195` B), expanded PCAP size (`27,242,609` B), and PCAP SHA-256 (`f755444d0b6eac847e07b73dea0774084b232d8577f536547a12f39b959d7833`) matched. No publisher cryptographic hash exists; integrity is verified via publisher byte size + ZIP CRC + local SHA-256. Minor URL hygiene notes logged in `AUD-S5-005`.
- **Full S13 Argus (`capture20110815-3.binetflow`):** Verified in Section 8 below.

### 2.2 PCAP Binary Headers, Packet Bounds, and Collection-Date Verification
Independent binary PCAP parsing of all **7 PCAPs** in [capture_inventory.csv](capture_inventory.csv) confirmed exact match on every byte count, packet count, truncation count, zero-length count, linktype (`ether`), start/end timestamp, and duration:

| Capture | Packets | Truncated | Clock Basis | First → Last Packet Clock | Duration (s) | Provider Collection Date |
|---|---:|---:|---|---|---:|---|
| `ctu-idseval-6-benign-user-traffic-1` | 75,356 | 0 | **Relative epoch (1970)** | `1970-01-01T00:00:07.071010Z` → `1970-01-01T22:40:48.934096Z` | 81,641.863086 | 2017-09-04 (summary) |
| `ctu-idseval-6-malicious-malware-1` | 146,426 | 1 | **Relative epoch (1970)** | `1970-01-01T00:00:00.000015Z` → `1970-01-06T22:07:49.678397Z` | 511,669.678382 | 2017-03-02 (summary) / 2017-03-08 (Botnet-230-1 end) |
| `ctu-idseval-6-malicious-malware-2` | 750,882 | 0 | **Relative epoch (1970)** | `1970-01-01T00:00:11.550301Z` → `1970-02-04T19:11:24.744019Z` | 3,006,673.193718 | 2018-02-20 (summary) / 2018-03-27 (Botnet-327-2 end) |
| `ctu-idseval-6-malicious-portscan-1` | 2,009 | 0 | Packet UTC | `2026-01-13T09:37:39.662506Z` → `2026-01-13T09:37:43.816253Z` | 4.153747 | 2026-01-13 |
| `ctu-idseval-6-malicious-portscan-2` | 206 | 0 | Packet UTC | `2026-01-13T09:38:25.068391Z` → `2026-01-13T09:38:26.809661Z` | 1.741270 | 2026-01-13 |
| `ctu-idseval-6-malicious-portscan-3` | 131,237 | 0 | Packet UTC | `2026-01-13T09:39:08.275690Z` → `2026-01-13T09:40:52.640955Z` | 104.365265 | 2026-01-13 |
| `MTA-LUMMA-2026-01-31` | 51,181 | 0 | Packet UTC | `2026-01-27T23:04:03.908927Z` → `2026-01-27T23:14:27.834350Z` | 623.925423 | 2026-01-27 (published 2026-01-31) |

### 2.3 Offline Zeek Extraction Reproducibility & Timestamp Representation
- All **7 Zeek 9.0.1 extractions** (`zeek/zeek@sha256:524cb0ce...`, `--network none`, read-only PCAP mount, `zeek -C -r /input.pcap 'LogAscii::use_json=T'`) were verified against `generated/provenance/*.extraction.json`: **51/51 logs** matched exact byte counts and SHA-256 hashes (including gzip-stored `conn.log.gz` for `malware-1` and `portscan-3`).
- **Timestamp audit for relative-clock captures:** No fabricated absolute UTC timestamps were introduced. In `capture_inventory.csv`, `actual_start_utc` and `actual_end_utc` are intentionally blank for the 3 relative-clock CTU captures. Because frozen `src/detection/behavioral/common.py` and `scripts/lam_evaluation.py` require ISO-8601 `Z` timestamps (`timestamp_utc`, `end_timestamp_utc`), the adapter preserves the relative epoch clock (`1970-01-01T00:00:00.000000Z..22:36:00Z`) unchanged and attaches an explicit `clock_basis` field (`"Relative PCAP epoch encoding; collection UTC and wall-clock window boundaries unavailable"`) to every dataset entry, population manifest, normalized CSV row, and blind review row. One wording tension in `rule_source_locks.json` / `evaluator-config.json` (`aggregation_scope: "UTC fixed window..."`) is flagged in `AUD-S5-002`.
- **Source-record reproducibility:** `check_source_bindings.py` verified 100% of extraction hashes, 6 window source censuses, and 24 Lumma rule-frame bindings. Storage portability of `/tmp/nt140-evaluation-datasets/` paths is flagged in `AUD-S5-001`.

---

## 3. CTU-IDSEVAL-6 Labeling Independence Audit

Independent inspection of `/tmp/nt140-evaluation-datasets/ctu/README.md`, `CTU-IDSEVAL-6-summary.csv`, all 6 `.labels.config` files, and all 6 `.conn-labeled.log` files inside `zeek.zip` confirmed every claim in [labeling_independence_review.md](labeling_independence_review.md):

1. **Malware 1 config-to-artifact provenance mismatch:**
   - `ctu-idseval-6-malicious-malware-1.conn-labeled.log` (90,060 well-formed rows) contains `Benign/Multicast` (74,787), `Malicious/(empty)` (14,795), `Background/(empty)` (323), and `Benign/Windows` (155) — and **0 `CC` rows**.
   - Yet `ctu-idseval-6-malicious-malware-1.labels.config` (2,669 lines) defines only `Background:`, `Background, ARP:`, `Malicious, CC:` (x2), `Benign, Microsoft:`, `Benign, Google:`, `Benign, Certificate-Check:`, and a malformed colon-less `Benign, Microsoft` header (line 48). It **never defines `Multicast` or `Windows`**. Therefore the published flow labels cannot be reproduced from the shipped config.
2. **Malware 2 labeled-log coverage limitation & config defect:**
   - `ctu-idseval-6-malicious-malware-2.conn-labeled.log` has 28,235 lines = 8 `#` comment lines + **2 blank lines** + **28,225 well-formed data rows** (explaining why the provider summary reported 28,227 flows).
   - Observed labels: `Malicious/(empty)` 18,323; `Malicious/CC` 8,320; `Background/(empty)` 1,003; `Benign/Multicast` 518; `Benign/Windows` 55; `Malicious/DNS` 6.
   - The provider labeled log terminates at relative timestamp **`431,974.723807 s`** (~5.0 days), whereas the PCAP and fresh Zeek 9.0.1 replay span **`3,006,684.744019 s`** (~34.8 days) with **`185,506` `conn.log` records** — leaving **84.8%** of replayed connections uncovered by provider flow labels. Line 60 of `malware-2.labels.config` also contains the malformed IP token `srcIP=192.168.113`.
3. **Benign user traffic 1 context & Ethernet source-MAC corroboration:**
   - Provider labeled log contains 35,064 rows: `Background/(empty)` 31,837; `Benign/(empty)` 3,227 (0 observed `ARP`/`DoH`/`DoT` detailed labels; fresh Zeek 9.0.1 yielded 35,046 `conn.log` rows).
   - Independent packet-level Ethernet source-MAC extraction from `ctu-idseval-6-benign-user-traffic-1.pcap` confirmed:
     - `192.168.1.114` (11,224 pkts), `fe80::5dd3:6bb3:7720:1e83` (2,322 pkts), and `fd2d:ab8c:225:0:ac00:3290:42b:5398` (420 pkts) originate **exclusively** from MAC `08:00:27:52:f4:11`.
     - `fd2d:ab8c:225::280` (`08:00:27:52:f4:11`: 1, `08:00:27:bc:b9:3d`: 3) and `fd2d:ab8c:225::b30` (`08:00:27:52:f4:11`: 3, `08:00:27:9d:05:4d`: 1) appear under multiple MACs, justifying their exclusion; moreover, both excluded IPv6 addresses had **0 TCP/UDP records** in `conn.log` (4 ICMP rows each), so exclusion affected 0 `RULE-006` windows.
4. **Portscans 1–3:** 2,001 / 202 / 131,150 rows, 100% labeled `Malicious/From_Malware` via `srcIP=147.32.80.37`; outside proposed cohort scope due to target mismatch and absent DNS/HTTP analyzer logs.
5. **Independence & truth granularity:** Provider labels are heuristic, flow-level (`conn`), and partially circular on ports/IPs (`443`, `449`, `53`, source IP). None were automatically promoted to event-level (time-window or HTTP-transaction) truth, and no missing labels were manufactured.

---

## 4. P0 Benign `RULE-006` (`CTU6-BENIGN-1:RULE-006`) Audit

### 4.1 Pre-Output Cohort Selection & Frozen Contract Verification
- [cohort_selection.md](cohort_selection.md) and [split_registry.json](split_registry.json) record P0 selection (`2026-12-14T01:37:52.378458+00:00`) prior to CTU detector output (`01:40:38Z`), based on capture context, feature coverage (`1,170/1,200` `orig_bytes`), and single-MAC host scoping. Note: because no separate pre-run Git commit was made, pre-output timestamp ordering is self-recorded (`AUD-S5-003`), while detector code/threshold freeze is cryptographically verified against `c29d29a`.
- Frozen `configs/behavioral_v1_1.json` (`0a488ba9...`) parameters match `evaluator-config.json` identically (`window_seconds=60`, `min_high_volume_payload_bytes=10485760`).
- Recomputing `scripts.lam_evaluation.rule_lock(rule)` on the effective 3-CIDR contract reproduced `b34b900be5df343e970bae04b8c89372348128be4503564e16fc32c4865b14c9` exactly.

### 4.2 Independent Full-Population Reproduction
Executing frozen `src.detection.behavioral.common.group_observations` + `src.detection.behavioral.outbound_flow` + `src.behavioral_cli.make_rows` / `adapter_rows` directly on `/tmp/nt140-evaluation-datasets/zeek-v1/ctu-idseval-6-benign-user-traffic-1/conn.log`:
- **Diagnostics:** `input_rows=35,046`, `unsupported_protocol:icmp=31,146`, `outside_originator_scope=2,700`, `retained_rows=1,200` (`798 tcp + 402 udp`; max scoped TCP/UDP timestamp `81,311.422471 s` inside `[22:35:00Z, 22:36:00Z)`).
- **Population & parity:** **273 windows** — **0 `ALERT`**, **263 `NO_ALERT`**, **10 `UNKNOWN`**.
- **Row-by-row comparison against `RULE-006-windows.csv` and `evaluator-ledger.csv`:** **273/273 exact match** on `event_id` (273 unique), `unit_id`, `rule_lock_id`, `alert_status`, timestamps, tuple, `feature_values`, `evidence_reference`, `reason`, and `source_record` (`csv_record:2..274`).

### 4.3 Root-Cause Audit of All 10 `UNKNOWN` Predictions
Inspecting all 10 `UNKNOWN` windows and their 30 underlying `conn.log` rows missing `orig_bytes` confirmed that every `UNKNOWN` is a **valid missing-data abstention under the frozen detector specification**, NOT an implementation or adapter defect:
- **7 TCP/443 windows (27 missing `orig_bytes` rows):** `192.168.1.114 -> 31.13.{67.35, 69.203, 77.12, 91.6}:443/tcp` (event IDs `E-6b626f48..`, `E-28191634..`, `E-e518a7b2..`, `E-d6054086..`, `E-c985652d..`, `E-416e5d0e..`, `E-2c7781f5..`). All 27 missing records are single-packet unanswered TCP SYN attempts (`conn_state="S0"`, `history="S"`, `orig_pkts=1`, `resp_pkts=0`, `orig_ip_bytes=48` or `52`, `duration=None`), where Zeek JSON omits `orig_bytes`.
- **3 UDP/53 IPv6 DNS windows (3 missing `orig_bytes` rows):** `fd2d:ab8c:225:0:ac00:3290:42b:5398 -> fd2d:ab8c:225::1:53/udp` (event IDs `E-394df59d..`, `E-5f0fb745..`, `E-a6d6c846..`; `conn.log` lines `32782`, `34705`, `34770`). Each missing row is a 1-packet query + 1-packet reply (`conn_state="SF"`, `history="Dd"`, `orig_ip_bytes=82` or `94`) where Zeek JSON omitted `duration`, `orig_bytes`, and `resp_bytes`.
- **Frozen rule behavior (`src/detection/behavioral/outbound_flow.py:37,72-77`):** When `orig_bytes_sum` is below `10,485,760` (observed sums are `None` to `11,077` B; `orig_ip_bytes_sum` is `52` to `15,353` B) and `orig_bytes_missing_rows > 0`, the rule refuses to impute `0` and emits `UNKNOWN` (`"Incomplete originator payload counts"`).
- **FPR status:** Remains **`BLOCKED_BY_DATA`** (`N/A`); zero `NO_ALERT` decisions are inferred as `TN`.

---

## 5. Candidate Positive Universe (`malware-1`, `malware-2`) Audit

Independent inspection of fresh Zeek 9.0.1 `conn.log` records for both CTU-IDSEVAL-6 malware captures confirms that **capture-level infection context does NOT establish a `RULE-006` high-originator-payload-volume positive universe**:
- **Malware 1 (`192.168.1.115`, Botnet-230-1):** `7,425` scoped TCP/UDP rows (`3,635` missing `orig_bytes`). Maximum single-window `orig_bytes` sum across the entire 6-day capture is **`56,622` bytes** (`192.168.1.115 -> 141.255.158.159:1177/tcp`), with **0 connections ≥ 1 MiB** and **0 windows ≥ 10 MiB**. Furthermore, link-local IPv6 `fe80::5dd3:6bb3:7720:1e83` appears 17,598 times in Malware 1 (confirming lab address/VM reuse), the clock is relative, and the shipped label config mismatches the labeled log.
- **Malware 2 (`192.168.1.113`, `fd2d:ab8c:225:0:ac13:6a8c:41cc:1f02`, Botnet-327-2):** `181,654` scoped TCP/UDP rows (`58,428` missing `orig_bytes`). Maximum single-window `orig_bytes` sum across the entire 34.8-day capture is **`1,092` bytes**, with **0 connections ≥ 1 MiB** and **0 windows ≥ 10 MiB**. An intermediate proxy, relative clock, and 84.8% provider-label coverage gap further preclude using provider labels as a complete positive universe.
- **Conclusion:** Codex rightly excluded both captures from automatic positive-universe certification and retained them as compatibility/triage evidence only.

---

## 6. Lumma Hold-Out (`MTA-LUMMA-2026-01-31`) Audit

### 6.1 Source Integrity, Pre-Output Registration, and Anti-Leakage Verification
- Official PCAP SHA-256 `f755444d0b6eac847e07b73dea0774084b232d8577f536547a12f39b959d7833` (`27,242,609` B, 51,181 packets, `2026-01-27T23:04:03.908927Z..23:14:27.834350Z`) independently verified.
- Answer PDF (`answers.txt`) p. 2 indeed contains typos (`10.1.28.58` and `154.92.1.49`), while the exercise LAN (`10.1.21.0/24`), p. 3 (`10.1.21.58`), and **87 PCAP packets** between `10.1.21.58` and `153.92.1.49:80` confirm the registered `10.1.21.58/32` scope.
- `split_registry.json` records `registered_before_detector_output_at_utc = 2026-12-14T01:29:50.474957+00:00` prior to Zeek extraction (`01:31:23Z`) and detector output (`01:40:38Z`), with `AUD-S5-003` noting the lack of a separate pre-run Git commit. Crucially, `git diff c29d29a` is empty and all 37 frozen source/config hashes match `c29d29a`, proving **zero post-inspection tuning or threshold modification**.

### 6.2 Independent 9-Rule Reproduction (425 Decisions) & `UNKNOWN` Root Cause
All 9 rule locks recomputed via `scripts.lam_evaluation.rule_lock` matched 9/9. Independent execution of all 5 behavioral modules (`beaconing`, `dns_anomaly`, `outbound_flow`) and all 4 HTTP profiles (`week3_detection.run_scenario` baseline + experimental) reproduced all **425 decisions** (**0 `ALERT`**, **424 `NO_ALERT`**, **1 `UNKNOWN`**) with 100% ID, feature, status, and matrix byte parity:

| Rule Profile | Unit | Applicable Population | ALERT | NO_ALERT | UNKNOWN | Feature / Visibility Notes |
|---|---|---:|---:|---:|---:|---|
| `RULE-004` | `time_window` (3600s) | 74 | 0 | 73 | **1** | All 319 scoped `conn.log` fields present |
| `RULE-005` | `time_window` (3600s) | 1 | 0 | 1 | 0 | 219 scoped port-53 DNS rows (`rcode` on 201/219, `answers` 110/219) |
| `RULE-006` | `time_window` (60s) | 106 | 0 | 106 | 0 | 319/319 `orig_bytes` observed |
| `RULE-007` | `time_window` (60s) | 106 | 0 | 106 | 0 | 319/319 `duration`/`orig_pkts`/`resp_pkts` observed |
| `RULE-008` | `time_window` (60s) | 106 | 0 | 106 | 0 | 319/319 `orig_bytes`/`resp_bytes` observed |
| `T1571` | `http_transaction` | 8 | 0 | 8 | 0 | All 8 cleartext HTTP transactions on port 80 |
| `T1071.001` | `http_transaction` | 8 | 0 | 8 | 0 | 2 POSTs to `whitepepper.su`, non-blank UAs, <10 requests |
| `T1105` | `http_transaction` | 8 | 0 | 8 | 0 | `text/html`/`text/plain` only; `files.total_bytes` on 1/8 |
| `T1071.001_R2_V2` | `http_transaction` | 8 | 0 | 8 | 0 | Same 8 transactions; experimental rule not met |

- **Root cause of the 1 `UNKNOWN` (`RULE-004`, `E-39804924bb4af20ab90b771f2ddaeaaebb8caf5b8ec738dc51d71f0e104d63fb`):** Window `2026-01-27T23:00:00Z..2026-01-28T00:00:00Z`, `10.1.21.58 -> 142.251.116.95:443/tcp` (17 Chrome HTTPS connections over 57.74 s). Two pairs of concurrent connections share identical microsecond start timestamps (`conn.log` L160/L163 at `1769555138.49422` and L172/L173 at `1769555138.585029`), yielding `duplicate_timestamp_fraction = 2/17 = 0.1176 > max_duplicate_timestamp_fraction (0.10)`. Frozen `beaconing.py` therefore emits `timing_observation="UNCERTAIN_RETRANSMISSION"` and `UNKNOWN` — a valid detector guard, not a defect.
- **Packet anchors & protocol opacity:** Independently verified all 6 request/reassembled frames (`24500`, `24601`, `24614`, `25270`, `25286`, `25298`) to `153.92.1.49:80` (`whitepepper.su`, 24 rule-frame bindings). The trace also contains **111 `ssl.log`**, **3 `quic.log`**, **3,598 `dce_rpc.log`**, **28 `kerberos.log`**, **13 `ldap.log`**, and **7 SMB** records (including encrypted HTTPS to follow-up `.cc` domains `holiday-forever.cc` and `communicationfirewall-security.cc`). Zero alerts on cleartext rules are **not** measured zero Recall or FN.

---

## 7. R2-v2 Adapters (`S01`, `S13`) Audit

Independent verification of `reports/evaluation_datasets/quy/generated/r2-v2/` and `r2-v2-replay/experimental/`:
- **Populations verified:**
  - `S01:T1071.001_R2_V2`: **1,377 decisions** (**83 `ALERT`**, **1,294 `NO_ALERT`**, **0 `UNKNOWN`**) — exactly **+14 alerts** over baseline `T1071.001` (69 → 83), 0 removed, 0 row mismatches against replay matrix.
  - `S13:T1071.001_R2_V2`: **2,586 decisions** (**57 `ALERT`**, **2,529 `NO_ALERT`**, **0 `UNKNOWN`**) — exactly **+12 alerts** over baseline `T1071.001` (45 → 57), 0 removed, 0 row mismatches against replay matrix.
- **Byte parity with accepted historical experimental matrices:**
  - S01 replay matrix SHA-256 `d2481a8128b1e770bd9b367629227448c9f0e3be13e96637e7c1cea591bdf12d` matched all 4 accepted historical R2-v2 matrices (`r2-v2-final.hE8egp`, `r2-v2-push.ROo3ij`, `r2-v2.wdJ1l8`, `r2_v2_independent_review`) byte-for-byte.
  - S13 replay matrix SHA-256 `0816bb8818dbd599a1e2eaf06f3531ffc31c97cb130202347814e14f6580d3e0` matched all 4 accepted historical R2-v2 matrices byte-for-byte.
- **No baseline substitution & exact frozen contract:** `source_adapter=normalized_csv`, `output_version=r2-v2`, `output_status=VERIFIED_ARTIFACT`, and `output_rule_lock_id` / every row `rule_lock_id` = `794babae4766b17df56674269ee31253ba7c95f904371685fbcd09ce3dc24c5d` (independently recomputed via `scripts.lam_evaluation.rule_lock`).
- **Source provenance:** Extraction hashes (`zeek-6b05e8ad...`, `zeek-f8664197...`), 1-to-1 `source_event_id` (`S01-HTTP-L000001..`, `S13-HTTP-L000001..`), and `src/evaluation/align_http_argus.py` historical hash note accurately documented; S01 raw-to-Zeek lineage properly retained as source-reported.
- **Prerequisite status:** Detector-output prerequisite for `T1071.001_R2_V2` is **SATISFIED** independently of ground-truth readiness (`BLOCKED_BY_DATA`).

---

## 8. Full S13 Argus (`capture20110815-3.binetflow`) Audit

Independent streaming decompression and schema audit of `reports/evaluation_datasets/quy/generated/argus/capture20110815-3.binetflow.gz`:
- **Transport completeness:** `response.headers` confirms `HTTP/1.1 200 OK`, `Last-Modified: Fri, 30 Jan 2015 16:25:03 GMT`, `Content-Length: 262668288`. Rejected partial transfers (`165,007,360` B and `39,845,888` B gz) are logged separately in `generated/argus-rejected-*.json`.
- **Exact size, schema, and checksums:**
  - Decompressed size: **`262,668,288` bytes** (exact match to `Content-Length`).
  - Records: **`1,925,149` data rows** across **15 columns** (`StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label`), **0 width errors**.
  - `StartTime` range (naive clock): `2011/08/15 17:13:40.449530` → `2011/08/16 09:36:00.806547`.
  - Label distribution: `Background` 1,853,207; `Botnet` 40,003; `Normal` 31,939 (115 distinct labels).
  - Locally computed SHA-256 (decompressed): **`d1d8aaea885870c64615261bd78ebf569e7d5b41adab2a6f3008702f4ded4503`** (`gzip` size `54,920,195` B, SHA-256 `c95f2e307b09e2af0481ddd63e8fc48ab43e3dc744ed26082142bde5310f1f31`).
  - Explicitly distinguished from provider checksum (`sha256_provider: None`; CTU MCFP publishes no cryptographic hash).
- **Timezone & truth boundary:** Across 2,185 S13 HTTP-origin Zeek connections, same-orientation 5-tuple ±2 s hypothesis testing yields 0 matches under UTC and 1 match under `Europe/Prague` (Argus CSV record `418422` vs Zeek `conn.log` line `18057`, delta `+1.813635 s`). Timezone properly remains **UNVERIFIED (`PENDING_THUONG`)**, and no Argus flow labels are propagated to HTTP transaction truth.

---

## 9. Evaluator, Frozen Hashes, Regression Suite, and Hygiene Verification

| Verification Check | Command / Scope | Independent Result |
|---|---|---|
| Unmodified evaluator (`scripts/lam_evaluation.py`) | Run across `ctu-p0`, `lumma-holdout`, `r2-v2` into `mktemp -d` | **PASS:** **4,661** predictions, **12** cohorts, **140** `ALERT`, **4,510** `NO_ALERT`, **11** `UNKNOWN`; **4,661/4,661** ground-truth & verdict `UNKNOWN`; **0** confusion matrices; all Precision/Recall/F1/FPR `N/A`; **0 byte-parity diffs** vs stored `evaluator/` receipts |
| Source bindings & packet crosswalk | `PYTHONPATH=. .venv/bin/python reports/evaluation_datasets/quy/generated/check_source_bindings.py` | **PASS:** all extraction hashes, 6 window censuses, and 24 Lumma rule-frame bindings verified |
| Frozen source/config hashes | 37 entries in `rule_source_locks.json` (`file_sha256`) | **PASS:** 37/37 exact match |
| Historical preservation | `historical_tracked_before.sha256` (493), `historical_local_inputs.sha256` (59), `accepted_v1_snapshot.sha256` (159) | **PASS:** 493/493, 59/59, 159/159 OK |
| Full regression test suite | `PYTHONPATH=. .venv/bin/pytest -q` | **PASS:** **333 passed, 25 subtests passed** (24.85 s) |
| Focused unittest discovery | `.venv/bin/python -m unittest discover -s tests -v` | **PASS:** 111 tests OK (1.78 s) |
| Package checksums | `sha256sum -c SHA256SUMS` & `local-output.sha256` | **PASS:** 12/12 and 169/169 OK |
| Diff, whitespace & link hygiene | `git diff --check`, LF/whitespace/EOF scan, relative link check | **PASS:** 0 diff warnings, 0 CRLF, 0 trailing whitespace, 22/22 valid markdown links |
| Git publication exclusion | `git check-ignore -v` on `generated/`, `.pcap`, `.binetflow.gz` | **PASS:** raw captures, Argus gzip, bulk CSVs, and `generated/` ignored; 4 unrelated untracked workspace files must remain excluded (`AUD-S5-006`) |

---

## 10. References

- [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md) — Detailed technical/operational findings (`AUD-S5-001`..`006`) and unavoidable data/evaluation limitations (`AUD-S5-L01`..`L05`).
- [final_acceptance_checklist.md](final_acceptance_checklist.md) — Criterion-by-criterion acceptance matrix and required handoff actions.
- [README.md](README.md), [evaluation_readiness.md](evaluation_readiness.md), [handoff_to_lam.md](handoff_to_lam.md), [labeling_independence_review.md](labeling_independence_review.md), [cohort_selection.md](cohort_selection.md), [reviewer_input_notes.md](reviewer_input_notes.md).
