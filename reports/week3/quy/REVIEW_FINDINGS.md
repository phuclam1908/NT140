# NT140 Week 3 — Independent Audit Review Findings

- **Audit Date (UTC):** 2026-12-06
- **Audited Branch / Base:** `feature/dquy-week3` @ `89162e8de2ed307f486b883358b428f0d6fb6709` (dirty working tree with uncommitted Codex Week 3 changes)
- **Integration Target Reference:** `origin/dev` @ `6dd698c9d8ee9bdae64b709a8cb539dad93c40af` (PR #12 merged; 5 commits ahead of local branch)
- **Supporting Audit Artifacts:** [`independent_audit/independent_run_manifest.json`](independent_audit/independent_run_manifest.json), [`independent_audit/baseline_comparison.csv`](independent_audit/baseline_comparison.csv), [`independent_audit/regression_review.csv`](independent_audit/regression_review.csv), [`independent_audit/metric_audit.csv`](independent_audit/metric_audit.csv), [`independent_audit/evidence_crosscheck.csv`](independent_audit/evidence_crosscheck.csv), [`independent_audit/integration_blockers.csv`](independent_audit/integration_blockers.csv)

> **Change Policy Compliance:** No core detector, evaluation, or analysis Python code was modified during this audit. All code defects below are recorded for Codex to remediate in the next phase.

## Summary by Severity

| Severity | Count | Finding IDs | Scope |
|---|---:|---|---|
| **BLOCKER** | 1 | `AUD-W3-014` | External data & group integration (not fixable by Codex code alone) |
| **HIGH** | 8 | `AUD-W3-001` – `AUD-W3-008` | Codex reproducibility, analytical correctness, CLI hardcoding, overstated claims, test gaps, provenance validation, branch sync (`AUD-W3-006` remediated in `cross_scenario_detection.md` during documentation pass) |
| **MEDIUM** | 4 | `AUD-W3-009` – `AUD-W3-012` | Manifest completeness, hardcoded scenario lists / S04 `0.0` chart display, `week3_traffic.py` override handling, same-capture experimental overfitting |
| **LOW** | 1 | `AUD-W3-013` | CSV CRLF vs LF line-ending convention |

---

## Detailed Findings

### AUD-W3-001 — Ephemeral `/tmp/nt140-week3-test-deps` test dependency breaks reproducibility
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `reports/week3/quy/README.md:19`, `requirements.txt:1-13`
- **Actual observation:** `pytest` (9.2.0) and `scapy` (2.8.0) are neither installed in `.venv` nor listed in `requirements.txt` (or a `requirements-dev.txt`). Codex installed them into `/tmp/nt140-week3-test-deps` and documented `PYTHONPATH=/tmp/nt140-week3-test-deps .venv/bin/python -m pytest -q`. Running `.venv/bin/python -m unittest discover -s tests -v` fails with 2 `ModuleNotFoundError: No module named 'pytest'` errors (`test_forensics_extract.py`, `test_network_deliverables.py`).
- **Expected behavior:** Documented test commands must run cleanly from the project's version-controlled environment specification without referencing ephemeral `/tmp` directories.
- **Reproduction steps:**
  1. Run `.venv/bin/python -m pip list` and observe neither `pytest` nor `scapy` is installed.
  2. Run `.venv/bin/python -m unittest discover -s tests -v` (fails with 2 import errors).
  3. Inspect `reports/week3/quy/README.md:19` referencing `PYTHONPATH=/tmp/nt140-week3-test-deps`.
- **Proposed correction:** Add a `requirements-dev.txt` (or test extras) declaring pinned `pytest` and `scapy`, update `reports/week3/quy/README.md` to document installation into `.venv` (plus a stdlib-only `unittest` command for Quý's 4 test files), and remove any reliance on `/tmp/nt140-week3-test-deps`.
- **Acceptance criteria:** Fresh `.venv` built from version-controlled requirements runs the full test suite (`pytest -q`) with 0 failures/errors and zero `/tmp` `PYTHONPATH` workarounds.

---

### AUD-W3-002 — Omission of `http_host` in `week3_traffic.py` merges distinct virtual hosts and corrupts IAT/CV statistics
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `src/analysis/week3_traffic.py:93`, `reports/week3/quy/generated/verified/baseline/beaconing_comparison.csv`
- **Actual observation:** `week3_traffic.py:93` builds the HTTP timing group key as `("src_ip", "dst_ip", "dst_port", "proto", "uri_path")`, omitting `http_host`. This diverges from the Week 2 feature definition (`week2_sn_beaconing.py`, `http_web_behavior_detector.py`), which groups by the 6-tuple including `http_host`. On real captures, this merges **3 multi-host groups in S01** (`173.192.170.88:80 /g1.php` and `/r.php` combining `www.lddwj.com` + `www.zkaoo.com`; `174.133.57.141:80 /p6.asp` combining `1.95622.com` + `a.95622.com`) and **2 multi-host groups in S13** (`173.192.170.88:80 /g1.php` producing a spurious `CV=0.282972 < 0.3` and `/r.php` `CV=0.518663` across `www.lddwj.com` + `www.zkaoo.com`).
- **Expected behavior:** HTTP timing analytics must use the same 6-tuple group key `(src_ip, dst_ip, dst_port, proto, http_host, uri_path)` as Week 2 and the T1071.001 detector, and expose `http_host` as an explicit column in `beaconing_comparison.csv`.
- **Reproduction steps:**
  1. Run `.venv/bin/python -m src.analysis.week3_traffic --run reports/week3/quy/generated/independent_replay/baseline`.
  2. Group `http_transaction_alert_matrix.csv` for S01 and S13 by `(src_ip, dst_ip, dst_port, proto, uri_path)` and count distinct `http_host` values.
  3. Observe 3 merged groups in S01 and 2 in S13, including `S13 173.192.170.88:80 /g1.php` (`n=173, CV=0.282972`).
- **Proposed correction:** Include `http_host` in the `zeek_http_transaction` group key and add an `http_host` column to `TIMING_FIELDS` in `src/analysis/week3_traffic.py` (empty string for `zeek_connection_start` rows). Add a unit test verifying two hosts on the same IP:port and URI path produce two separate timing rows.
- **Acceptance criteria:** No distinct `http_host` values are merged in `beaconing_comparison.csv`; unit test passes; regenerated timing CSV matches Week 2 `/sn.php` and per-host S13 values.

---

### AUD-W3-003 — Standalone detector and evaluation CLIs still hardcode S01 paths, prefix, and output directory
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `src/detection/http_nonstandard_port.py:36,117,133-143`, `src/detection/http_web_behavior_detector.py:87,236,271-291`, `src/detection/executable_ingress_detector.py:95,237,257-266`, `src/evaluation/normalize_http_alerts.py:83,86-87,229-236`, `src/evaluation/align_http_argus.py:293-339`, `src/evaluation/label_coverage_report.py:3-6,32-155`
- **Actual observation:** Codex parameterized only internal Python function signatures (`logs=`, `outdir=`, `scenario=`) for use by `week3_detection.py`. Direct CLI invocation of all 6 modules still lacks `--zeek-dir`, `--outdir`, `--scenario`, `--argus-timezone`, or `--experiment`, and defaults directly to `data/processed/scenario-01-neris/zeek`, `reports/week2/quy/generated`, `S01-HTTP-`, and `Europe/Prague`. `label_coverage_report.py:main()` remains completely hardcoded to S01 Week 2 paths and prose.
- **Expected behavior:** Each standalone CLI should support explicit multi-scenario arguments (`--zeek-dir`, `--outdir`, `--scenario`, `--source-ip` repeatable, `--argus-timezone`) while keeping backward-compatible Week 2 defaults when invoked without them (or clearly documenting deprecation if superseded).
- **Reproduction steps:**
  1. Run `.venv/bin/python -m src.detection.http_nonstandard_port --help` and `.venv/bin/python -m src.evaluation.normalize_http_alerts --help`.
  2. Observe absence of `--zeek-dir`, `--outdir`, and `--scenario`.
  3. Inspect `src/evaluation/align_http_argus.py:320-324` and `src/evaluation/label_coverage_report.py:3-6`.
- **Proposed correction:** Expose optional `--zeek-dir`, `--outdir`, `--scenario` (for normalizer/aligner), `--argus-timezone` (for aligner), and repeatable `--source-ip` in the `argparse` definitions of the standalone scripts while preserving existing default values so Week 2 commands and tests remain unbroken.
- **Acceptance criteria:** Every detector and evaluation CLI can run against an arbitrary scenario Zeek directory and isolated output directory directly from the command line without touching `reports/week2/quy/generated`, while all Week 2 tests still pass.

---

### AUD-W3-004 — Overstated byte-for-byte parity claim for S01 baseline CSVs in `IMPLEMENTATION_HANDOFF.md`
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `reports/week3/quy/IMPLEMENTATION_HANDOFF.md:10`, `src/analysis/week3_detection.py:106`, `src/evaluation/align_http_argus.py:198`
- **Actual observation:** `IMPLEMENTATION_HANDOFF.md:10` states *"So sánh CSV baseline theo byte với bản logic cũ."* Independent byte comparison between `reports/week2/quy/generated/` and `reports/week3/quy/generated/verified/baseline/S01/` shows only 5 of 7 core CSVs match byte-for-byte:
  1. `web_behavior_alerts.csv` differs in 3 cells (`burst_gap_s` is `60` int from `week3_detection.py:106` vs `60.0` float from Week 2 CLI default).
  2. `http_argus_alignment_review.csv` differs in **2,713 cells** across all 1,377 rows: `argus_row_number` shifted from the 41,270-row subset `reports/week1/generated/neris_labeled_flows.csv` (e.g., row `12`) to the 2,824,636-row raw `capture20110810.binetflow` (e.g., row `675879`), and `notes` dropped `"; Prague timezone assumption"`.
  3. Additionally, `frozen-s01/http_transaction_alert_matrix.csv` differs from `week2/quy/generated/http_transaction_alert_matrix.csv` because the MZ ledger was omitted when creating `frozen-s01`.
- **Expected behavior:** Handoff documentation must distinguish exact metric/count parity from byte-for-byte parity, preserve `60.0` float formatting if byte parity is desired, and explicitly record that `argus_row_number` depends on which Argus CSV file was supplied (`neris_labeled_flows.csv` vs full `capture20110810.binetflow`).
- **Reproduction steps:**
  1. Compare SHA-256 of `reports/week2/quy/generated/*.csv` against `reports/week3/quy/generated/verified/baseline/S01/*.csv`.
  2. Diff `web_behavior_alerts.csv` and `http_argus_alignment_review.csv`.
- **Proposed correction:** Pass `60.0` (consistent with `http_web_behavior_detector.py:281`) in `week3_detection.py:106`; include `argus_source_file` or document the `argus_row_number` file-scope change clearly in `IMPLEMENTATION_HANDOFF.md` and `README.md`; replace the blanket byte-match claim with exact per-file parity results.
- **Acceptance criteria:** `IMPLEMENTATION_HANDOFF.md` accurately lists which files are byte-identical vs semantically identical with explained provenance differences, and `web_behavior_alerts.csv` matches Week 2 formatting (`60.0`).

---

### AUD-W3-005 — Missing regression tests and edge-case bugs in experimental T1071.001 heuristic
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `tests/test_week3_detection.py:1-109`, `src/detection/http_web_behavior_detector.py:51-56,119,130,140,173-185,201`
- **Actual observation:**
  1. `tests/test_week3_detection.py` has only 5 tests and **zero** tests exercising `irregular_post_with_large_successful_responses_and_missing_ua`, zero negative controls for that branch, and zero tests for `week3_traffic.py` or `before_after.csv`.
  2. `http_web_behavior_detector.py:174` checks `if experiment and cv is not None and cv > max_post_cv:`. If a burst of >=10 POSTs has identical timestamps (`positive == []` -> `cv is None`), BOTH `post_flag` and `irregular_flag` evaluate to `False`.
  3. Line 177 calls raw `int(event["response_body_len"])` without safe parsing (unlike `executable_ingress_detector.py:67-74`), risking unhandled `ValueError` on malformed numeric strings only in experimental mode.
  4. Line 119 uses `include_bare=experiment is not None` while lines 140, 174, and 201 use truthy `if experiment:` — passing `{}` enables bare hex parsing while still emitting `rule_id="HTTP_WEB_BEHAVIOR_V1"`.
  5. Line 51-56 drops non-long-hex bare query tokens from `all_query_parameter_names` when `include_bare=True`, subtly diverging from baseline `parse_qsl(..., keep_blank_values=True)`.
- **Expected behavior:** Every new experimental branch must have positive and negative-control regression tests, consistent `experiment is not None` + schema validation, safe integer parsing for `response_body_len`, and explicit handling of `cv is None` burst cases.
- **Reproduction steps:**
  1. Inspect `tests/test_week3_detection.py` and confirm `irregular_post_with_large_successful_responses_and_missing_ua` never appears.
  2. Feed 12 POST events with identical timestamp `ts=100.0`, empty UA, and `response_body_len=200000` into `detect(..., experiment=load_experiment(...))` and observe 0 alerts.
  3. Call `detect(..., experiment={})` and observe bare hex parsing activates while `rule_id` remains `HTTP_WEB_BEHAVIOR_V1`.
- **Proposed correction:** Validate experimental config keys upfront, use consistent `experiment is not None`, parse `response_body_len` safely, decide and test `cv is None` behavior explicitly, and add comprehensive unit tests for `irregular_flag` (positive + benign negative control with UA present or <3 large responses), `week3_traffic.py`, and `before_after.csv`.
- **Acceptance criteria:** All new experimental branches and edge cases have passing positive and negative unit tests in `tests/test_week3_detection.py`.

---

### AUD-W3-006 — Original Codex `cross_scenario_detection.md` lacked required 14-section structure and linked to gitignored `generated/` files
- **Severity:** `HIGH` *(Documentation portion remediated during this audit; artifact tracking/linking policy still requires Codex/Quý alignment before PR)*
- **Affected file / line / artifact:** `reports/week3/quy/cross_scenario_detection.md` (original 73-line Codex draft), `.gitignore:48`
- **Actual observation:** Codex's draft compressed the report to 73 lines across 5 brief headings (missing dedicated sections for Research Objectives, Pipeline Architecture, Feature & Rule Definitions, Reproducibility, Handoff to Lâm, and Conclusions & Future Work), omitted S13 `/sn.php` from the timing table, and linked directly to `generated/verified/baseline/*.csv` and `*.png` which are ignored by `.gitignore` (`reports/**/generated/`), producing broken links on GitHub.
- **Expected behavior:** The final Week 3 report must cover all 14 required sections in Vietnamese (preserving standard English technical terminology), include S13 `/sn.php` alongside S01 `/sn.php` and S13 `/ajax.php`, and reference either tracked summary tables/artifacts or explicitly label gitignored local replay paths.
- **Reproduction steps:** Inspect `.gitignore:48` (`reports/**/generated/`) and compare original `cross_scenario_detection.md` headings against Section 11 requirements.
- **Proposed correction:** Expand and restructure `reports/week3/quy/cross_scenario_detection.md` to all 14 sections grounded in verified outputs (completed in this audit), and for PR submission either commit compact non-transaction summary CSVs outside `generated/` (e.g., `reports/week3/quy/artifacts/` following Lâm's PR #12 convention) or clearly mark local replay paths.
- **Acceptance criteria:** `cross_scenario_detection.md` contains all 14 sections, accurate verified metrics, and zero broken relative links on GitHub.

---

### AUD-W3-007 — `pcap.sha256` verification is skipped when `http.log` is non-empty, and `absence_confirmed()` checks are fragile
- **Severity:** `HIGH`
- **Affected file / line / artifact:** `src/analysis/week3_detection.py:44-50, 82-96`, `scripts/extract_week3_zeek.sh:20`
- **Actual observation:** `run_scenario()` only compares `logs/pcap.sha256` against `scenario["pcap_sha256"]` inside `absence_confirmed()` when `has_http` is `False`. If `http.log` is non-empty (S01/S13), a wrong `pcap.sha256` (e.g., pointing `--scenario S13 --zeek-dir data/processed/scenario-01-neris/zeek`) is silently accepted! In addition, `absence_confirmed()` checks `capture.is_file()` without checking non-empty content, and relies on native `tshark -Y http.request` without checking configured `http_decode_ports` or payload labels.
- **Expected behavior:** Whenever `logs/pcap.sha256` exists, its hash must be validated against `scenario["pcap_sha256"]` regardless of whether `http.log` is empty or non-empty (returning `EXTRACTION_INCOMPLETE` or `EXECUTION_FAILED` on mismatch unless an explicit override flag is provided). `absence_confirmed()` should also verify non-empty `capture_info.txt`.
- **Reproduction steps:**
  1. Run `.venv/bin/python -m src.analysis.week3_detection --scenario S13 --zeek-dir data/processed/scenario-04-rbot/zeek ...` vs a fixture with non-empty `http.log` and mismatched `pcap.sha256`.
  2. Observe `run_scenario()` succeeds without checking `pcap.sha256` when `http.log` is non-empty.
- **Proposed correction:** Add unconditional `pcap.sha256` verification whenever `logs/pcap.sha256` is present; verify `capture_info.txt` is non-empty in `absence_confirmed()`; document in `extract_week3_zeek.sh` that `tshark_http_frames.txt` is native dissection and cross-reference Thương's payload verification for non-standard ports.
- **Acceptance criteria:** Mismatched `pcap.sha256` with non-empty `http.log` fails validation; covered by a new unit test in `test_week3_detection.py`.

---

### AUD-W3-008 — Working branch is 5 commits behind `origin/dev` (PR #12 missing), contains stray untracked files, and changes git blobs locked by PR #12
- **Severity:** `HIGH`
- **Affected file / line / artifact:** Git branch `feature/dquy-week3` (`89162e8` vs `origin/dev` `6dd698c`), untracked files `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`, `origin/dev:reports/week2/lam/source_lock.json`
- **Actual observation:**
  1. `feature/dquy-week3` is based on `89162e8` (PR #11), 5 commits behind `origin/dev` (`6dd698c`, PR #12 merged). Consequently, Lâm's Week 2 canonical ID registry (`EVD-048..055`), `tests/test_http_web_behavior_detector.py`, and `tests/test_lam_review_provenance.py` are absent from the local branch.
  2. Four unrelated untracked files sit in the working tree (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`).
  3. Modifying the 6 Week 2 files in `src/detection/*` and `src/evaluation/*` alters their git blob SHAs compared to `reports/week2/lam/source_lock.json` (which pins Week 2 commit `4c084785`). While Lâm's unit tests pass without `--source-root`, running `lam_week2_review.py --source-root .` on a Week 3 checkout will reject those 6 files by design.
- **Expected behavior:** Before opening a Week 3 PR, `feature/dquy-week3` should sync cleanly with `origin/dev` (without rewriting shared history), exclude stray legacy files from commits, pass the combined test suite including PR #12 tests, and explicitly document the Week 2 `source_lock.json` commit boundary in the handoff to Lâm.
- **Reproduction steps:** Run `git status` and `git log --oneline HEAD..origin/dev`.
- **Proposed correction:** Merge `origin/dev` into `feature/dquy-week3` after approval, keep stray local files untracked/archived outside the PR, run all tests including PR #12 tests, and add the `source_lock.json` note to the handoff.
- **Acceptance criteria:** Clean PR diff containing only Week 3 deliverables, synced with `origin/dev`, with all unit + PR #12 tests passing.

---

### AUD-W3-009 — `run_manifest.json` omits dirty-worktree state, experimental config hash, and `week3_traffic.py` hash; duplicates Week 2 rule parameters
- **Severity:** `MEDIUM`
- **Affected file / line / artifact:** `src/analysis/week3_detection.py:106, 198-207`
- **Actual observation:** `run_manifest.json` records `"commit": "89162e8..."` without `"git_dirty": true`, making an uncommitted worktree look like a clean PR #11 commit. `manifest["sources"]` omits `configs/week3_http_experimental.json` and `src/analysis/week3_traffic.py`. Week 2 detector thresholds (`4, 64, 0.75, 10, 0.8, 0.8, 60`) are hardcoded separately in line 106 and lines 201–203.
- **Expected behavior:** Define one shared `WEEK2_RULE_PARAMETERS` constant passed to detectors and logged in `run_manifest.json`; record `git_dirty` boolean (and modified file list) plus hashes for `configs/week3_http_experimental.json` and `src/analysis/week3_traffic.py`.
- **Reproduction steps:** Inspect `reports/week3/quy/generated/independent_replay/experimental/run_manifest.json` and `src/analysis/week3_detection.py:106,198-207`.
- **Proposed correction:** Refactor parameters into a single dict constant; add `git_dirty`, `experimental_config` fingerprint, and `week3_traffic` fingerprint to the manifest.
- **Acceptance criteria:** Manifest accurately reflects dirty status, all executed config/code SHA-256 hashes, and single-source-of-truth detector parameters.

---

### AUD-W3-010 — Hardcoded scenario lists, missing `EXECUTION_FAILED` alignment reason in rule matrix, and S04 `0.0` display in traffic chart/before-after CSV
- **Severity:** `MEDIUM`
- **Affected file / line / artifact:** `src/analysis/week3_detection.py:164-172, 178`, `src/analysis/week3_traffic.py:105, 119, 124-128, 164-172`
- **Actual observation:**
  1. `week3_detection.py:178` (`choices=("S01", "S04", "S13")`) and `week3_traffic.py:119` (`for sid in ("S01", "S04", "S13")`) hardcode scenario IDs instead of reading from `configs/scenarios.json`.
  2. `week3_detection.py:164` only appends Argus alignment status to `cross_scenario_rule_matrix.csv`'s `reason` column for `INPUT_MISSING` or `TIMEZONE_UNVERIFIED`, silently omitting `EXECUTION_FAILED`.
  3. `week3_traffic.py:105,164-172` reports `http_infected_origin_per_hour = 0.0` for S04 and plots a `0.0` bar instead of distinguishing `NOT_APPLICABLE`, and `before_after.csv` emits `0,0,0,0` for S04 without a `status` column.
- **Expected behavior:** Scenario IDs should load dynamically from `configs/scenarios.json`; `EXECUTION_FAILED` alignment must surface in `rule_matrix` reasons; S04 HTTP rate and `before_after.csv` should explicitly indicate `NOT_APPLICABLE` rather than ambiguous `0.0` / `0`.
- **Reproduction steps:** Inspect `src/analysis/week3_detection.py:164,178`, `src/analysis/week3_traffic.py:119,164-172`, `traffic_comparison.csv`, and `before_after.csv`.
- **Proposed correction:** Load scenario keys dynamically from `configs/scenarios.json`; include `EXECUTION_FAILED` in line 164; carry scenario `status` into `traffic_comparison.csv` / `before_after.csv` and annotate `N/A (NOT_APPLICABLE)` on `traffic_rates.png` for S04.
- **Acceptance criteria:** Adding a 4th scenario to `configs/scenarios.json` requires no code edits; failed alignment appears in `rule_matrix` reason; S04 is visually and tabularly distinct from observed-zero HTTP.

---

### AUD-W3-011 — `week3_traffic.py` ignores `--zeek-dir` overrides and crashes on out-of-repo metadata paths
- **Severity:** `MEDIUM`
- **Affected file / line / artifact:** `src/analysis/week3_traffic.py:38-47`
- **Actual observation:** `week3_traffic.py:38` always reads `repo / scenario["zeek_dir"]` instead of reading each scenario's actual `zeek_dir` from `<run>/run_manifest.json`. Line 47 calls `metadata_path.relative_to(repo)`, raising `ValueError` if an external Zeek directory is used; line 43-44 raises uncaught `StopIteration`/`FileNotFoundError`/`ZeroDivisionError` if metadata is missing or malformed.
- **Expected behavior:** `week3_traffic.py` should read `run_manifest.json` (when present) to follow the exact `zeek_dir` and `hosts` used by `week3_detection.py`, handle external paths safely, and validate `duration > 0`.
- **Reproduction steps:** Run `week3_detection.py --scenario S04 --zeek-dir /tmp/external_zeek --out ...`, then run `week3_traffic.py --run ...` and observe it ignores `/tmp/external_zeek`.
- **Proposed correction:** Resolve `zeek_dir` and `hosts` from `<run>/run_manifest.json` with fallback to `configs/scenarios.json`; guard `relative_to(repo)` with `is_relative_to(repo)`; raise clear error or set `status="INPUT_MISSING"` if metadata is missing.
- **Acceptance criteria:** `week3_traffic.py` honors custom `--zeek-dir` / `--source-ip` runs and handles external paths without crashing.

---

### AUD-W3-012 — Same-capture overfitting / data leakage in experimental T1071.001 heuristics
- **Severity:** `MEDIUM`
- **Affected file / line / artifact:** `configs/week3_http_experimental.json:1-8`, `src/detection/http_web_behavior_detector.py:139-185`
- **Actual observation:** The experimental `irregular_post_with_large_successful_responses_and_missing_ua` rule introduces 5 tightly fitted thresholds (`>=10` POSTs, `>=0.8` POST fraction, `>=3` 2xx responses `>=131,072` bytes, `>=0.8` missing UA fraction) engineered directly around S13's single observed `/ajax.php` group (50 POSTs, 100% empty UA, 3 responses of 209–249 KB). Similarly, `distributed_bare_hex_post` pools `(src, port, proto, path)` specifically for the observed S01/S13 CB2 multi-IP pattern. Neither rule has been evaluated on hold-out malware captures or independent benign headless POST/API traffic.
- **Expected behavior:** Experimental heuristics must remain strictly isolated behind `--version experimental`, must NOT replace the frozen Week 2 baseline, and must not be reported as validated detection gains without independent benign + hold-out testing.
- **Reproduction steps:** Compare `configs/week3_http_experimental.json` thresholds against S13 `/ajax.php` statistics in `EVD-035` and `beaconing_comparison.csv`.
- **Proposed correction:** Keep experimental rules clearly tagged `HTTP_WEB_BEHAVIOR_W3_EXPERIMENTAL` and `unvalidated`; add an explicit overfitting/leakage warning in `configs/week3_http_experimental.json` or README and design hold-out + benign API evaluation tests before any promotion.
- **Acceptance criteria:** Baseline remains default and frozen; documentation explicitly classifies experimental deltas (+31 S01, +94 S13) as in-sample diagnostic experiments rather than validated generalization gains.

---

### AUD-W3-013 — Generated CSVs use CRLF (`\r\n`) instead of team-standard LF (`\n`)
- **Severity:** `LOW`
- **Affected file / line / artifact:** `src/evaluation/normalize_http_alerts.py:58`, `src/evaluation/align_http_argus.py:51`, `src/detection/http_nonstandard_port.py:120`, `src/detection/http_web_behavior_detector.py:251`, `src/detection/executable_ingress_detector.py:88`, `src/evaluation/label_coverage_report.py:20`
- **Actual observation:** Python's `csv.DictWriter` defaults to `lineterminator="\r\n"`, causing all generated Week 3 CSVs to have CRLF endings despite Thương's team CSV standard (`reports/week2/thuong/handoff.md` §0: UTF-8 no BOM, LF).
- **Expected behavior:** New Week 3 summary CSV writers should standardize on LF (`lineterminator="\n"`) where it does not break Week 2 byte-parity locks, or explicitly declare CRLF/LF in `.gitattributes`.
- **Reproduction steps:** Run `file reports/week3/quy/generated/independent_replay/baseline/cross_scenario_baseline.csv` and observe `CRLF line terminators`.
- **Proposed correction:** Set `lineterminator="\n"` in Week 3 summary writers (`week3_detection.py`, `week3_traffic.py`) or document EOL conventions consistently across `.gitattributes` and `README.md`.
- **Acceptance criteria:** Consistent, documented line-ending policy with no noisy git diffs across Linux/Windows.

---

### AUD-W3-014 — External data and group integration blockers prevent final 3×3 Precision/Recall/F1/FPR scoring and Week 3 group closure
- **Severity:** `BLOCKER` *(Data & Group Integration — outside Codex code scope)*
- **Affected file / line / artifact:** `data/raw/scenario-13-virut/labeled-flows/` (missing full `capture20110815-3.binetflow`), `data/raw/scenario-04-rbot/pcap/` (missing `botnet-capture-20110815-rbot-dos-icmp.pcap`), `README.md:15,42,63,96`, `reports/week1/lam/dataset_manifest.csv:3-4`, `reports/week3/thi/` (absent), `reports/week3/lam/` (absent), `evidence/thuong/manifest.json`
- **Actual observation:**
  1. **Missing ground truth & benign controls:** Full S13 Argus flow file (262.67 MB) is unavailable locally; S01 HTTP alignment has `0` confirmed `From-Normal` transactions; no rule-specific independent adjudication ledger exists for any of the 9 (rule × scenario) cells; S04 ICMP DoS PCAP is missing.
  2. **Missing teammate Week 3 deliverables:** `reports/week3/thi/cross_scenario_behavior_evidence.md` and `reports/week3/lam/{final_threat_intel.md,detection_summary.md}` do not exist yet; Thương's `cross_scenario_forensics.md` resides under `analysis/network-forensics/` rather than `reports/week3/thuong/`.
  3. **Stale metadata & pending IDs:** `README.md` and `reports/week1/lam/dataset_manifest.csv` still list Scenario-05 (`Botnet-46`) and wrong S13 filename/size/SHA-256/packet count/duration; `README.md` references non-existent `configs/scenarios.yaml` and `docs/contribution_guide.md`; Thương's `NF-08..NF-18` await canonical `FND-NNN` assignment by Lâm; legacy `nomcom.com` remains in Week 1 docs (corrected in PR #12); Thương's `EVD-026..047` are rendered TShark extracts rather than Wireshark GUI screenshots, and `EVD-006..025` GUI screenshots remain pending.
- **Expected behavior:** Quantitative 3×3 Precision/Recall/F1/FPR metrics must remain `N/A` until full S13 Argus, independent benign HTTP controls, and rule-specific adjudication are available; group-level stale manifests, finding IDs, and missing Week 3 reports must be resolved during Lâm's integration phase.
- **Reproduction steps:** Inspect [`independent_audit/integration_blockers.csv`](independent_audit/integration_blockers.csv) and [`independent_audit/metric_audit.csv`](independent_audit/metric_audit.csv).
- **Proposed correction:** Track each blocker by owner (`INT-001`..`INT-009` in `integration_blockers.csv`) without overwriting teammates' files; keep all 9 metric cells `N/A` with documented reasons until data/adjudication prerequisites are met.
- **Acceptance criteria:** Every blocker in `integration_blockers.csv` is either resolved with verified inputs/PRs or explicitly accepted as a documented limitation in the final group report.
