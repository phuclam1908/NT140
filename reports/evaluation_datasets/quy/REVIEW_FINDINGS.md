# NT140 — Section 5 Evaluation Dataset Independent Audit Findings

- **Audit date:** 2026-12-14 (UTC)
- **Branch / Base:** `feature/dquy-evaluation-datasets` @ `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`
- **PR #20 reference inspected (read-only):** `35b5111b00ac9985750bd8d43981634e9c5e25e5`
- **Overall technical acceptance status:** **`ACCEPTED_WITH_LIMITATIONS`**

Findings are separated into **Section A (Technical, Provenance, and Packaging Findings)** and **Section B (Unavoidable Data and Scientific Evaluation Limitations)**. No findings block technical artifact acceptance of the frozen outputs or evaluator compatibility; Section B items keep all scientific performance metrics `BLOCKED_BY_DATA` (`N/A`).

---

## Section A — Technical, Provenance, and Packaging Findings

### AUD-S5-001 — External raw archives and Zeek logs live in volatile `/tmp` storage and are referenced via host-local `/tmp` paths

- **Severity:** **Medium** (Operational / Handoff Portability)
- **Actual evidence:**
  - `dataset_manifest.csv` (rows 2–19, 21–26), `capture_inventory.csv` (rows 2–8), `generated/provenance/*.extraction.json`, and every behavioral `evidence_reference` JSON object in `generated/{ctu-p0,lumma-holdout}/RULE-*-windows.csv` reference paths under `/tmp/nt140-evaluation-datasets/{ctu,lumma,zeek-v1}/...` (e.g., `/tmp/nt140-evaluation-datasets/zeek-v1/ctu-idseval-6-benign-user-traffic-1/conn.log`).
  - `generated/check_source_bindings.py:15` hardcodes `TEMP = Path('/tmp/nt140-evaluation-datasets/zeek-v1')` and asserts `Path(evidence['input_path']) == log` (line 42).
- **Reproducibility:**
  1. Run `ls -la /tmp/nt140-evaluation-datasets/` on the preparation host (present today, 2026-12-14).
  2. Inspect `head -n 2 reports/evaluation_datasets/quy/generated/ctu-p0/RULE-006-windows.csv` and confirm `evidence_reference.input_path` points to `/tmp/...`.
  3. On a separate machine or after host reboot, `/tmp/nt140-evaluation-datasets/` will not exist unless archived externally.
- **Impact:**
  - Because `input_sha256` and `record_lines` are embedded in every `evidence_reference`, cryptographic provenance is intact; however, if the host reboots before archiving, or if Lâm/Thi/Thương receive only the Git branch without an accompanying external archive, they cannot directly dereference raw PCAPs or the exact Zeek 9.0.1 logs (and a fresh Zeek extraction would generate new UIDs).
- **Required correction:**
  - Before closing the handoff to Lâm/Thi/Thương, bundle `/tmp/nt140-evaluation-datasets/` (excluding/or noting license restriction on MTA Lumma redistribution — see `dataset_manifest.csv` row 7 `"No redistribution grant recorded"`) and `reports/evaluation_datasets/quy/generated/` into an internal checksummed handoff archive or persistent external storage location (consistent with Section 4's archive handoff practice), and document that downstream reviewers should resolve log files by `input_sha256` + `extraction_id` rather than literal `/tmp` path.

---

### AUD-S5-002 — Relative-clock CTU6 `RULE-006` contract inherits `"UTC fixed window"` wording in `aggregation_scope` and ISO `1970-01-01T...Z` column names

- **Severity:** **Medium** (Time-Provenance Precision / Certification Boundary)
- **Actual evidence:**
  - `ctu-idseval-6-benign-user-traffic-1.pcap` packet headers begin at Unix epoch `7.071010 s` (`1970-01-01T00:00:07.071010Z`) and end at `81,648.934096 s` (`1970-01-01T22:40:48.934096Z`) — a relative clock without an absolute UTC anchor.
  - While `capture_inventory.csv`, `population_inventory.csv`, `RULE-006-population.json`, `RULE-006-windows.csv`, `blind-window-review.csv`, and `evaluator-config.json` (`datasets` entry) all carry explicit `clock_basis: "Relative PCAP epoch encoding; collection UTC and wall-clock window boundaries unavailable"`, `rule_source_locks.json:5` and `generated/ctu-p0/evaluator-config.json:65` still read `"aggregation_scope": "UTC fixed window by originator IP, responder IP/port and transport protocol"` (inherited verbatim from frozen `src/behavioral_cli.py`).
  - Furthermore, evaluator schema fields `timestamp_utc`, `end_timestamp_utc`, `first_observation_utc`, and `last_observation_utc` store `1970-01-01T...Z` relative-epoch values to satisfy `scripts/lam_evaluation.py:105-110`.
- **Reproducibility:**
  1. Inspect `reports/evaluation_datasets/quy/rule_source_locks.json` line 5 and `reports/evaluation_datasets/quy/generated/ctu-p0/evaluator-config.json` line 65.
  2. Compare against `capture_inventory.csv` row 2 (`actual_start_utc` blank; `clock_basis` = relative epoch encoding) and `RULE-006-population.json` lines 2, 8, 32.
- **Impact:**
  - No UTC timestamp was fabricated (collection date `2017-09-04` was NOT spliced onto packet times). However, a reader inspecting only `aggregation_scope` or `timestamp_utc` without checking `clock_basis` could mistake the `1970-01-01T...Z` window bounds for absolute UTC, and 60-second window phase alignment on a relative clock cannot be aligned to absolute wall-clock UTC minutes without a provider clock anchor.
- **Required correction:**
  - Do not alter frozen `src/behavioral_cli.py` or `scripts/lam_evaluation.py` for this handoff. During Lâm/Thương's formal cohort registration for `CTU6-BENIGN-1:RULE-006`, explicitly record in the reviewer-signed `lam-evaluation-population-v1` rationale whether relative-clock 60-second windowing is accepted as a negative-control time basis or remains blocked pending a CTU clock anchor.

---

### AUD-S5-003 — Pre-output split registration (`split_registry.json`) and P0 selection (`cohort_selection.md`) are self-recorded rather than locked in a pre-run Git commit

- **Severity:** **Low** (Procedural Auditability)
- **Actual evidence:**
  - `split_registry.json` records `"registered_before_detector_output_at_utc": "2026-12-14T01:29:50.474957+00:00"` and `"p0_cohort_selection_utc": "2026-12-14T01:37:52.378458+00:00"`, preceding detector output generation at `01:40:38Z` (`08:40:38 +0700`).
  - However, `generated/finalize_indexes.py:94` rewrote `split_registry.json` at `01:42:13Z` (`08:42:13 +0700`), `cohort_selection.md` has mtime `01:43:50Z`, and the entire package sits uncommitted on top of `c29d29a` with no pre-run Git commit locking the split registration before detector execution.
- **Reproducibility:**
  1. Run `stat -c '%y %n'` on `split_registry.json`, `cohort_selection.md`, and `generated/{ctu-p0/RULE-006-windows.csv,lumma-holdout/RULE-004-windows.csv}`.
  2. Inspect `reports/evaluation_datasets/quy/generated/finalize_indexes.py` line 94 and `git log -n 1`.
- **Impact:**
  - Anti-leakage of **detector code, thresholds, and feature semantics** IS cryptographically proven: `git diff c29d29a` is empty and 37/37 frozen source/config hashes match pre-existing merged `dev` (`c29d29a`). Only the chronological ordering of split registration / P0 cohort selection relative to detector output relies on self-recorded timestamps rather than an immutable pre-run Git commit.
- **Required correction:**
  - Acceptable with disclosure for the current package given proven zero detector/config drift from `c29d29a`. For future hold-out intakes, commit `split_registry.json` and `cohort_selection.md` to Git before running offline extraction or detectors, and avoid overwriting `split_registry.json` in post-run index scripts.

---

### AUD-S5-004 — Generated `evaluator-config.json` files inherit stale `base_commit` from `configs/lam_evaluation.json`

- **Severity:** **Low** (Metadata Consistency)
- **Actual evidence:**
  - `generated/{ctu-p0,lumma-holdout,r2-v2}/evaluator-config.json` all record `"base_commit": "c541a4038ed1f570f6944b23447c7b33ae7c0ac7"` because `generated/prepare_populations.py:102` spreads `**BASE` from `configs/lam_evaluation.json` without updating `base_commit` to `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`.
  - Meanwhile `README.md`, `rule_source_locks.json`, `split_registry.json`, `evaluation_readiness.md`, and `r2-v2-replay/experimental/run_manifest.json` accurately record `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`.
- **Reproducibility:**
  1. Inspect line 2 of `reports/evaluation_datasets/quy/generated/{ctu-p0,lumma-holdout,r2-v2}/evaluator-config.json` vs `configs/lam_evaluation.json`.
- **Impact:**
  - Informational only; `scripts/lam_evaluation.py` does not incorporate `base_commit` into `rule_lock_id` or output metrics, and all 37 source/config SHA-256 locks match `c29d29a`. Could confuse an automated provenance parser reading `evaluator-config.json`.
- **Required correction:**
  - When Lâm merges or regenerates formal adjudication configs from these templates, set `base_commit` to the active `dev` HEAD (`c29d29acfc220bb2c331b750f1a1ab7f0c3552e5` or subsequent merge commit).

---

### AUD-S5-005 — Minor URL normalization and source-URL precision issues in `dataset_manifest.csv`

- **Severity:** **Low / Informational** (Manifest Hygiene)
- **Actual evidence:**
  - `dataset_manifest.csv` rows 11–12 record `source_url` with unnormalized parent traversal segments: `https://malware-traffic-analysis.net/2026/01/31/../../../about.html` and `.../../../../about.gif` (canonical URLs: `https://malware-traffic-analysis.net/about.html` and `/about.gif`).
  - `dataset_manifest.csv` row 10 records `source_url` for extracted `2026-01-31-traffic-analysis-exercise-answers.pdf` as `https://malware-traffic-analysis.net/2026/01/31/page2.html` (the HTML page linking to `answers.pdf.zip`), rather than `https://malware-traffic-analysis.net/2026/01/31/2026-01-31-traffic-analysis-exercise-answers.pdf.zip` as used for extracted archive members in rows 13–19.
- **Reproducibility:**
  1. Inspect rows 10–12 of `reports/evaluation_datasets/quy/dataset_manifest.csv`.
- **Impact:**
  - Zero impact on SHA-256 verification, evaluator intake, or scientific interpretation; minor canonicalization blemish in bibliographic provenance.
- **Required correction:**
  - Optional cleanup in a future manifest refresh: normalize rows 11–12 to canonical root URLs and point row 10 to the `.pdf.zip` URL (recording `page2.html` as referrer if needed).

---

### AUD-S5-006 — Four pre-existing unrelated untracked files remain in the working tree

- **Severity:** **Low** (Git Publication Hygiene)
- **Actual evidence:**
  - `git status --untracked-files=all` lists four unrelated files outside `reports/evaluation_datasets/quy/`: `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, and `reports/week2/quy/handoff_to_lam.md`.
- **Reproducibility:**
  1. Run `git status --untracked-files=all`.
- **Impact:**
  - Running `git add .` or `git add -A` would sweep unrelated personal/historical artifacts (including a `.docx` binary) into the Section 5 PR.
- **Required correction:**
  - Stage only explicit paths under `reports/evaluation_datasets/quy/` (excluding `generated/`, already ignored by `.gitignore`) when preparing the commit/PR.

---

## Section B — Unavoidable Data and Scientific Evaluation Limitations

### AUD-S5-L01 — All 4,661 predictions remain unadjudicated (`UNKNOWN` truth) and all 3 universes remain uncertified

- **Severity:** **Critical for Scientific Scoring (Expected / Properly Preserved)**
- **Actual evidence:**
  - Unmodified `scripts/lam_evaluation.py` confirms 4,661/4,661 rows across 12 cohorts carry `ground_truth_label=UNKNOWN`, `verdict=UNKNOWN`, `independent_verification=PENDING`, `alert_universe.complete=false`, `positive_universe.complete=false`, `negative_universe.complete=false`, 0 eligible confusion matrices, and `Precision=Recall=F1=FPR=N/A`.
- **Reproducibility:**
  1. Run the 3-cohort evaluator loop from `handoff_to_lam.md` into `mktemp -d`.
- **Impact:**
  - No detection performance metric can be reported yet. Neither `0 ALERT` nor `NO_ALERT` establishes `TN` or `FN`.
- **Required correction:**
  - Independent human reviewers (Lâm, Thi, Thương) must adjudicate unit-level ground truth and issue reviewer-signed `lam-evaluation-population-v1` manifests and universe certifications before scoring.

---

### AUD-S5-L02 — CTU-IDSEVAL-6 label/config provenance mismatch (`malware-1`), coverage truncation (`malware-2`), relative clocks, and lack of `RULE-006` high-volume positives

- **Severity:** **High (Dataset Ground-Truth & Target Suitability)**
- **Actual evidence:**
  - `malware-1`: Shipped `.labels.config` never defines `Multicast` or `Windows` and defines `Malicious, CC`, yet `.conn-labeled.log` has 74,787 `Benign/Multicast`, 155 `Benign/Windows`, and 0 `CC` rows. Maximum scoped `RULE-006` window `orig_bytes` is `56,622` B (`3,635/7,425` missing `orig_bytes`).
  - `malware-2`: `.conn-labeled.log` has 28,225 data rows (+2 blank lines = 28,227 reported) ending at `431,974.7 s`, missing 84.8% of the 185,506 fresh Zeek `conn.log` rows (`3,006,684.7 s`); line 60 of `.labels.config` has malformed `srcIP=192.168.113`. Maximum scoped `RULE-006` window `orig_bytes` is `1,092` B (`58,428/181,654` missing `orig_bytes`).
  - `benign-user-traffic-1`: Relative 1970 clock; 30/1,200 scoped TCP/UDP `conn.log` rows lack `orig_bytes` (27 TCP `S0` + 3 UDP `SF` omitted-duration/bytes rows), legitimately producing 10 `UNKNOWN` `RULE-006` predictions.
- **Reproducibility:**
  1. Inspect `zeek.zip` and `labels.zip` under `/tmp/nt140-evaluation-datasets/ctu/` vs fresh Zeek logs under `/tmp/nt140-evaluation-datasets/zeek-v1/`.
- **Impact:**
  - Neither CTU malware capture can supply a certified `RULE-006` positive universe; provider flow labels cannot be auto-propagated to window-level truth.
- **Required correction:**
  - Keep CTU malware captures out of automatic positive scoring; source or independently verify high-originator-volume positive captures matching `RULE-006`'s target semantics if Recall/F1 on `RULE-006` is desired.

---

### AUD-S5-L03 — Lumma hold-out (`MTA-LUMMA-2026-01-31`) protocol opacity, host-selected slice bias, and non-equivalence of zero alerts to zero Recall

- **Severity:** **High (Hold-Out Visibility & Interpretation Boundary)**
- **Actual evidence:**
  - Zeek 9.0.1 replay observed only 8 cleartext HTTP transactions (all port 80; 6 to `whitepepper.su`: 2 GET `/api/set_agent`, 2 POST `/api/set_agent?...&act=log`, 2 GET `/favicon.ico`) alongside 111 `ssl.log` (including follow-up `.cc` domains `holiday-forever.cc` and `communicationfirewall-security.cc`), 3 `quic.log`, and 3,598 `dce_rpc.log` records.
  - 1 `RULE-004` window (`10.1.21.58 -> 142.251.116.95:443/tcp`) abstained as `UNKNOWN` (`UNCERTAIN_RETRANSMISSION`) due to 2/17 coincident microsecond connection starts (`11.76% > 10%`).
  - Exercise capture is a 623.9 s host-selected slice (`10.1.21.58`), not full-site enterprise traffic, and has no redistribution grant recorded.
- **Reproducibility:**
  1. Inspect `/tmp/nt140-evaluation-datasets/zeek-v1/2026-01-31-traffic-analysis-exercise/{http,ssl,quic,dce_rpc}.log` and `generated/lumma-holdout/RULE-004-windows.csv`.
- **Impact:**
  - Zero alerts across 9 profiles (`424 NO_ALERT`, `1 UNKNOWN`) cannot be interpreted as measured zero Recall or 424 FN; encrypted C2/payload sessions are outside cleartext HTTP visibility, and per-unit target truth is unreviewed.
- **Required correction:**
  - Retain `BLOCKED_BY_DATA` until Thi/Lâm independently adjudicate which visible units actually satisfy each rule's target definition and document out-of-visibility TLS/QUIC activity separately.

---

### AUD-S5-L04 — Full S13 Argus lacks provider cryptographic checksum and retains UNVERIFIED naive-clock timezone

- **Severity:** **Medium (Forensic Alignment Boundary)**
- **Actual evidence:**
  - `capture20110815-3.binetflow` (`262,668,288` B, `1,925,149` rows) matches HTTP 200 `Content-Length`, but CTU MCFP publishes no MD5/SHA-256 (`sha256_provider: None`); `d1d8aaea...` is locally computed.
  - `StartTime` (`2011/08/15 17:13:40.449530`..`2011/08/16 09:36:00.806547`) has no timezone; across 2,185 S13 HTTP-origin Zeek connections, same-orientation 5-tuple ±2 s checks find 0 UTC matches and only 1 `Europe/Prague` match (Argus record `418422` vs Zeek `conn.log` line `18057`, delta `+1.813635 s`).
- **Reproducibility:**
  1. Inspect `generated/argus/{response.headers,integrity-and-tuple-review.json,timezone-hypothesis-anchors.csv}`.
- **Impact:**
  - Single hypothesis match cannot certify timezone, Argus `Dir` semantics, or HTTP transaction ground truth.
- **Required correction:**
  - Keep timezone `UNVERIFIED` (`PENDING_THUONG`) and retain Argus labels strictly as flow-level associations pending Thương's independent forensic review.

---

### AUD-S5-L05 — Historical S01 raw-PCAP-to-Zeek extraction lineage remains source-reported

- **Severity:** **Low / Inherited Limitation**
- **Actual evidence:**
  - Local S01 PCAP (`b89cd593...`) and Zeek extraction logs (`zeek-6b05e8ad...`) match all registered hashes and accepted experimental matrices byte-for-byte, but S01 lacks a legacy extraction completion sidecar (unlike S13), as previously documented in Section 4 (`AUD-S4-L01`) and Lâm's PR #19 acceptance.
- **Reproducibility:**
  1. Compare `evaluation_readiness.md` row `S01 R2-v2` with `reports/validation/lam/behavioral/README.md`.
- **Impact:**
  - Does not block R2-v2 adapter or evaluator verification; noted for completeness so S01 lineage is not overstated as freshly re-extracted.
- **Required correction:**
  - Preserve existing historical S01 extraction unchanged for baseline/R2-v2 continuity and retain the source-reported lineage disclosure.
