# NT140 Week 3 — Final Independent Acceptance Re-Review

- **Audit Date (UTC):** 2026-12-06
- **Reviewer Role:** Independent Network Security Researcher, Detection Validation Engineer, Software QA Engineer, Technical Reviewer
- **Repository:** `phuclam1908/NT140` (`/home/nguyendinhquy/NT140`)
- **Working Branch / Local `HEAD`:** `feature/dquy-week3` @ `89162e8de2ed307f486b883358b428f0d6fb6709` (dirty working tree; uncommitted; no remote `feature/dquy-week3` branch)
- **Latest `origin/dev`:** `6dd698c9d8ee9bdae64b709a8cb539dad93c40af` (PR #12 by Lâm merged; local branch is **5 commits behind** `origin/dev`)
- **Latest Open PR:** PR #13 by Thi on `origin/feature/thi-week3-communication` @ `ff9bd9c6e8513c3dd8a49575be164e4acce7ef31` (**OPEN / UNMERGED**)
- **Final Acceptance Decision:** **`ACCEPTED_WITH_LIMITATIONS`** *(Implementation & QA remediation verified; quantitative 3×3 Precision/Recall/F1/FPR evaluation remains **`BLOCKED_BY_DATA`**, and clean `origin/dev` integration + selective PR commit staging remain required at merge time.)*

> **Review Integrity Policy:** No core detector, evaluation, or analysis logic was modified during this re-review. No commit, merge, rebase, push, or PR creation was executed. All Codex claims were independently verified from disk, raw PCAP/Argus inputs, fresh isolated pipeline replays, clean `PYTHONPATH`-unset test runs, and an isolated `origin/dev@6dd698c` integration archive.

---

## 1. Executive Summary

All **12 implementation, analytical, reproducibility, and QA findings** from the prior audit (`AUD-W3-001`–`AUD-W3-007`, `AUD-W3-009`–`AUD-W3-013`) were **independently verified as RESOLVED**. The remaining **2 findings** are accurately classified and NOT disguised as resolved:
- **`AUD-W3-008` (`PARTIAL` — Integration defect, intentionally deferred per non-merging review policy):** Local `feature/dquy-week3` remains 5 commits behind `origin/dev@6dd698c` and retains 4 legacy untracked files in the working tree. Crucially, an independent isolated overlay against `origin/dev@6dd698c` confirmed **zero file-path conflict** with Lâm's PR #12 (including `tests/test_http_web_behavior_detector.py`) and passed all **`225` tests and `11` subtests**.
- **`AUD-W3-014` (`BLOCKED` — Missing input data & group dependencies):** Full S13 Argus flows (`capture20110815-3.binetflow`), S04 ICMP PCAP (`botnet-capture-20110815-rbot-dos-icmp.pcap`), independent `From-Normal` HTTP controls, and independent rule-specific adjudication verdicts remain genuinely absent. All 9 cells of the 3×3 evaluation matrix therefore remain **`N/A`** with documented reasons.

Minor non-blocking discrepancies observed during re-review (Section 5) are limited to small documentation sync items (`IMPLEMENTATION_HANDOFF.md` retaining pre-fix `179`/`213` test counts alongside post-fix notes; `cross_scenario_detection.md` referencing the pre-re-review `CHANGES_REQUIRED` status and pre-PR #13 Thi status) and one low-impact CLI edge case (`src/week3_cli.py:26`). None affects pipeline correctness, reproducibility, or scientific validity.

---

## 2. Verification Status for All 14 Findings

| Finding ID | Prior Severity | Codex Claim | Independent Re-Review Verdict | Remaining Issue Classification | Independent Verification Evidence |
|---|---|---|---|---|---|
| `AUD-W3-001` | HIGH | RESOLVED | **VERIFIED_RESOLVED** | None | `requirements-dev.txt` pins `pytest==9.2.0` & `scapy==2.8.0` on top of `-r requirements.txt`; both installed in `.venv`; `env -u PYTHONPATH .venv/bin/python -m pytest -q` passes **191/191** with zero `/tmp` dependencies. |
| `AUD-W3-002` | HIGH | RESOLVED | **VERIFIED_RESOLVED** | None | `src/analysis/week3_traffic.py:13,113` includes `http_host` in the 6-tuple HTTP timing key and CSV schema. Independent replay confirms S13 `173.192.170.88:80 /g1.php` splits into `www.lddwj.com` (`n=166`, **CV=`0.314962`**) and `www.zkaoo.com` (`n=7`, **CV=`1.185255`**); former spurious pooled `0.282972` eliminated. |
| `AUD-W3-003` | HIGH | RESOLVED | **VERIFIED_RESOLVED** *(minor edge note)* | Minor CLI edge case (`week3_cli.py:26`) | Shared `src/week3_cli.py` exposes `--scenario`, `--zeek-dir`, `--outdir`, repeatable `--source-ip`, plus `--argus-timezone`, `--experiment`, and `--input` across all 6 standalone CLIs while keeping Week 2 defaults; verified by `test_standalone_pipeline_routes_all_six_clis`. |
| `AUD-W3-004` | HIGH | RESOLVED | **VERIFIED_RESOLVED** | None | `WEEK2_PARAMETERS["burst_gap_s"] = 60.0` restores **6/7** byte-identical S01 CSVs vs Week 2 (`web_behavior_alerts.csv` now byte-identical). Direct provenance audit proves the 7th CSV (`http_argus_alignment_review.csv`) matches **1,377/1,377** source Argus records between raw `capture20110810.binetflow` and Week 1 subset `neris_labeled_flows.csv`. |
| `AUD-W3-005` | HIGH | RESOLVED | **VERIFIED_RESOLVED** | None | `http_web_behavior_detector.py` adds `validate_experiment()`, safe `response_bytes()`, exact `SUCCESS_STATUSES` check, consistent `experiment is not None`, and documented rejection of undefined `cv is None`. `tests/test_week3_review.py` covers positive/negative/edge cases (`12` new tests). |
| `AUD-W3-006` | HIGH | RESOLVED | **VERIFIED_RESOLVED** *(minor doc sync)* | Documentation defect (minor sync only) | `cross_scenario_detection.md` preserves all 14 sections, includes S13 `/sn.php`, and all 9 Week 3 markdown files have **0 broken relative links**. Minor stale lines noted in Section 5 (`IMPLEMENTATION_HANDOFF.md:17,32`; `cross_scenario_detection.md:53,308`). |
| `AUD-W3-007` | HIGH | RESOLVED | **VERIFIED_RESOLVED** | None | `week3_detection.py:86-94` validates `logs/pcap.sha256` against `scenario["pcap_sha256"]` unconditionally whenever `pcap.sha256` exists (even when `http.log` is non-empty); `absence_confirmed()` checks non-empty `capture_info.txt`; covered by `test_nonempty_http_rejects_wrong_capture`. |
| `AUD-W3-008` | HIGH | PARTIAL | **CONFIRMED_PARTIAL** | **Integration defect** (deferred until commit/sync step) | Branch remains 5 commits behind `origin/dev@6dd698c` and uncommitted per review instructions; 4 legacy untracked files remain in worktree. Isolated `origin/dev@6dd698c` overlay passed **225 tests + 11 subtests** with zero conflicts. |
| `AUD-W3-009` | MEDIUM | RESOLVED | **VERIFIED_RESOLVED** | None | `WEEK2_PARAMETERS` shared across detector, CLI, and manifest; `run_manifest.json` now logs `git_dirty`, `git_status`, `experimental_config` SHA-256, `week3_traffic.py`, and `week3_cli.py`. |
| `AUD-W3-010` | MEDIUM | RESOLVED | **VERIFIED_RESOLVED** | None | Scenarios load dynamically from `configs/scenarios.json`; `rule_matrix()` surfaces `EXECUTION_FAILED` alignment in `reason`; S04 shows `http_status=NOT_APPLICABLE`, blank HTTP rate/deltas, and `N/A (NOT_APPLICABLE)` in `traffic_rates.png`. |
| `AUD-W3-011` | MEDIUM | RESOLVED | **VERIFIED_RESOLVED** | None | `week3_traffic.py` reads `zeek_dir` and `hosts` from `run_manifest.json`, handles out-of-repo metadata paths without `relative_to(repo)` crashes, and returns `INPUT_MISSING` / `INVALID_CAPTURE_DURATION` for missing or non-positive durations. |
| `AUD-W3-012` | MEDIUM | RESOLVED | **VERIFIED_RESOLVED** *(implementation)* / **LIMITATION_PERSISTS** *(methodology)* | **Scientific methodology limitation** | Experimental rules stay strictly isolated under `--version experimental`, tagged `unvalidated`, and explicitly documented as in-sample S01/S13 diagnostic development. Out-of-sample generalization remains unvalidated until hold-out and benign automated HTTP datasets exist. |
| `AUD-W3-013` | LOW | RESOLVED | **VERIFIED_RESOLVED** | None | All 6 Week 3 summary CSVs verified pure LF (`has_crlf=False`); transaction/detector CSVs intentionally keep Week 2 CRLF for byte-level parity. |
| `AUD-W3-014` | BLOCKER | BLOCKED | **CONFIRMED_BLOCKED** | **Missing input data** + **Team integration dependencies** | Confirmed `data/raw/` contains no full S13 Argus file and no S04 ICMP PCAP; 0 confirmed `From-Normal` HTTP controls; no rule-specific adjudication ledger; Thi PR #13 is open/unmerged; Lâm Week 3 reports pending. All 9 metric cells rightly stay `N/A`. |

---

## 3. Independent Reproduction Commands & Results

All reproductions were executed into a new isolated output directory `reports/week3/quy/generated/final_rereview_replay/`, leaving `generated/verified/`, `generated/review-resolution/`, `generated/independent_replay/`, and `reports/week2/quy/generated/` completely untouched.

### 3.1. Commands Executed

```bash
# 1. Repository state & formatting check (read-only)
git fetch origin --prune
git status
git rev-parse HEAD origin/dev origin/feature/thi-week3-communication
git rev-list --count HEAD..origin/dev
git diff --check

# 2. Independent baseline, experimental, and traffic analytics replay
OUT=reports/week3/quy/generated/final_rereview_replay
rm -rf "$OUT"
.venv/bin/python -m src.analysis.week3_detection --out "$OUT" --version baseline
.venv/bin/python -m src.analysis.week3_detection --out "$OUT" --version experimental
.venv/bin/python -m src.analysis.week3_traffic \
  --run "$OUT/baseline" --experimental-run "$OUT/experimental"

# 3. Clean test execution with PYTHONPATH unset
env -u PYTHONPATH .venv/bin/python -m pytest -q

# 4. Isolated origin/dev@6dd698c integration test (without modifying primary worktree)
I=$(mktemp -d /tmp/nt140-rereview-integ.XXXXXX)
P="$PWD/.venv/bin/python"
git archive 6dd698c | tar -x -C "$I"
cp -r src/. "$I/src/"
cp tests/test_week3_detection.py tests/test_week3_review.py "$I/tests/"
cp configs/week3_http_experimental.json "$I/configs/"
(cd "$I" && env -u PYTHONPATH "$P" -m pytest -q)
rm -rf "$I"
```

### 3.2. Actual Test & Hygiene Counts

| Check | Environment | Actual Result | Matches Codex Claim? |
|---|---|---|---|
| `git diff --check` | Primary dirty working tree | Exit `0` (no whitespace/conflict markers) | Yes |
| `env -u PYTHONPATH .venv/bin/python -m pytest -q` | `.venv` with `requirements-dev.txt` (`pytest 9.2.0`, `scapy 2.8.0`), `PYTHONPATH` unset | **`191 passed`** in `25.75s` (exit `0`) | Yes (`191 passed`) |
| Isolated `origin/dev@6dd698c` archive + Week 3 overlay | Clean temp dir, `env -u PYTHONPATH`, all 13 test files (incl. Lâm's PR #12 suite + Quý's Week 3 suites) | **`225 passed, 11 subtests passed`** in `23.54s` (exit `0`) | Yes (`225 passed, 11 subtests passed`) |

### 3.3. Artifact Comparison & Provenance Verification

1. **Transaction matrices & alert CSVs (`baseline` and `experimental` × `S01`, `S04`, `S13`):**
   - **12/12 files** (`http_transaction_alert_matrix.csv` and `http_alerts_long.csv`) are **100% byte-identical** across `final_rereview_replay/`, `verified/`, and `review-resolution/`.
   - Verified counts:
     - **S01:** `1,377` tx (`1,236` UIDs), baseline `52 / 69 / 16` (`137` hits, `122` unique, `2` MZ matches); experimental `52 / 100 / 16` (`168` hits, `122` unique).
     - **S04:** `0` HTTP tx, `NOT_APPLICABLE`, header-only CSVs in both versions.
     - **S13:** `2,586` tx (`2,185` UIDs), baseline `87 / 45 / 20` (`152` hits, `112` unique, `0` MZ); experimental `87 / 139 / 20` (`246` hits, `162` unique).
2. **S01 Baseline vs Week 2 (`reports/week2/quy/generated/`):**
   - **6/7 core CSVs are 100% byte-identical:** `nonstandard_http_port_alerts.csv`, `web_behavior_alerts.csv`, `executable_ingress_events.csv`, `executable_ingress_candidates.csv`, `http_transaction_alert_matrix.csv`, `http_alerts_long.csv`.
   - **7th CSV (`http_argus_alignment_review.csv`) semantic & source-row provenance proof:**
     - Across all `1,377` rows × `27` columns, differences are strictly confined to **2 columns**: `argus_row_number` (`1,377` rows) and `notes` (`1,336` direct rows: `'Exact directed 5-tuple + start within window; Prague timezone assumption'` → `'Exact directed 5-tuple + start within window'`). All other `25` columns (`transaction_id`, `zeek_uid`, 5-tuple, `match_status`, `argus_start_raw`, `argus_start_utc`, `argus_end_utc`, `argus_start_minus_zeek_s`, `argus_label_for_review`, `provisional_label_policy`, `independent_direct_flow_match`, `evaluation_gate`, etc.) are **100% identical**.
     - **Direct source-row verification:** Resolving every `argus_row_number` in the Week 3 CSV against raw `data/raw/scenario-01-neris/labeled-flows/capture20110810.binetflow` (2,824,636 flows) and every `argus_row_number` in the Week 2 CSV against `reports/week1/generated/neris_labeled_flows.csv` (41,270 flows) matches **`1,377/1,377` rows (`0` mismatches)** on `(StartTime, Dur, Proto, SrcAddr, Sport, DstAddr, Dport, Label)`. This proves the row-number change reflects exact source-file provenance rather than alignment drift.
3. **Corrected HTTP Timing Grouping by `http_host` (`beaconing_comparison.csv`):**
   - `http_host` column verified present.
   - **S13 `173.192.170.88:80 /g1.php`:** Reproduced exact per-host CVs:
     - `www.lddwj.com`: `166` events, **CV = `0.314962`**
     - `www.zkaoo.com`: `7` events, **CV = `1.185255`**
   - The former pooled `CV = 0.282972` (< 0.3) no longer appears in `beaconing_comparison.csv` or any report conclusion.
   - S01 `/g1.php`, `/r.php`, `/p6.asp` and S13 `/r.php` are likewise separated by `http_host`, while `/sn.php` and `/ajax.php` CVs remain unchanged (`2.354637`, `1.196438`, `3.694358`, `2.440573`, `2.600688`).
4. **S04 `NOT_APPLICABLE` Verification in Tables & Charts:**
   - `traffic_comparison.csv`: `http_status=NOT_APPLICABLE`, `http_infected_origin_per_hour=""` (empty, not `0.0`).
   - `before_after.csv`: `baseline_status=NOT_APPLICABLE`, `experimental_status=NOT_APPLICABLE`, numeric delta columns blank (`,,,,`).
   - `traffic_rates.png` (visually inspected): S04 has no HTTP bar and is explicitly labeled **`N/A (NOT_APPLICABLE)`**.
   - `selected_http_timing.png` (visually inspected): displays all 5 S01/S13 `/sn.php` and `/ajax.php` groups cleanly.
5. **Summary CSV Line Endings & Manifest Completeness:**
   - All 6 Week 3 summary CSVs verified pure LF (`has_crlf=False`).
   - `experimental/run_manifest.json` verified to contain `git_dirty: true`, `git_status`, `experimental_config` SHA-256 (`b24f8dcb...6794`), `week2_rule_parameters` (`burst_gap_s: 60.0`), and all 9 source module hashes (including `week3_traffic.py` and `week3_cli.py`).

---

## 4. `origin/dev` Integration, `test_http_web_behavior_detector.py` & Evidence Cross-Check

### 4.1. PR #12 (`origin/dev@6dd698c`) Compatibility & `tests/test_http_web_behavior_detector.py`
- **No path collision:** Lâm added `tests/test_http_web_behavior_detector.py` (21 synthetic R2 boundary tests) in PR #12. Codex did **not** create or modify `tests/test_http_web_behavior_detector.py`; instead, Quý's Week 3 tests live cleanly in `tests/test_week3_detection.py` and `tests/test_week3_review.py`.
- **Both suites pass together:** In the isolated `origin/dev@6dd698c` archive overlay, all 13 test modules (Lâm's `test_http_web_behavior_detector.py`, `test_lam_review_provenance.py`, `test_prepare_lam_iocs.py`; Thương's forensic/validator suites; Quý's Week 2 + Week 3 suites) execute together and pass (`225 passed, 11 subtests passed`).
- **Week 2 `source_lock.json` boundary:** Modifying the 6 modules in `src/detection/*` and `src/evaluation/*` intentionally updates their git blob SHAs relative to Lâm's Week 2 `reports/week2/lam/source_lock.json` (which pins commit `4c084785`). This is now clearly documented in `handoff_to_lam.md`, `review_resolution.md`, `IMPLEMENTATION_HANDOFF.md`, and `cross_scenario_detection.md`.

### 4.2. Evidence ID Registry & Cross-Check Against Thi's Open PR #13 (`ff9bd9c`)
- **Canonical ID compliance (per merged `origin/dev:reports/week2/lam/id_registry.md`):**
  - Quý's legacy Week 1 `FND-001/002/003` map canonically to **`FND-004/005/006`**.
  - **`EVD-026..031`** (S04), **`EVD-032..040`** (S13), and **`EVD-041..047`** (S01) belong to Thương's merged catalogs (`89162e8`).
  - **`EVD-048..055`** are allocated in Lâm's merged Week 2 registry (`6dd698c`, resolving the prior `EVD-026..033` collision).
  - Neither Quý's Week 3 artifacts nor Thi's PR #13 allocate conflicting `FND-NNN` or `EVD-NNN` IDs.
- **Cross-check with Thi's PR #13 (`origin/feature/thi-week3-communication@ff9bd9c` — OPEN, NOT MERGED):**
  - **S04 (`malware_communication_analysis.md`, `attack_timeline.csv` S04-01..11):** Confirms IRC C2 (`EVD-026/027`), failed `.synflood`/`.tcpflood ack` with 0 TCP packets (`EVD-029`), UDP flood to `147.32.96.69:161` (`EVD-028`, Thi independently observed `239/240` packets in `[1200, 1201)`s), and Ping timeout reconnect (`EVD-030`). Fully consistent with Quý's S04 `NOT_APPLICABLE` HTTP classification and unsupported-protocol gap.
  - **S13 (`s13_communication_analysis.md`, `attack_timeline.csv` S13-01..13):** Confirms CB2 `tcp/6667` (`EVD-034`, frames 1670/1673/1904), SOCKS5 → SMTP 587 (`EVD-032/033`), 61 reverse-tunnel HTTP webmail requests (`EVD-039`, frame 5551), inbound open-proxy GET `tcp/3389` (`EVD-039`, frame 205371), 50 POST `/ajax.php` (`EVD-035`, explicitly flagging it as a coverage handoff to Quý rather than an unverified FN), disguised PE `/bd.jpg` & `/hn.gif` + `/new.exe` (`EVD-036`), `184.173.217.40:443` REJ loop (`EVD-037`), spoofed Linux UA (`EVD-038`), and unconfirmed fast-flux (`EVD-040`). Aligns 100% with Quý's `detection_gap_cases.csv` and `evidence_crosscheck.csv`.
  - **Provenance boundary:** Thi's PR #13 explicitly marks aggregate S13/S04 counts outside Thi's screenshots as `SOURCE_REPORTED` (PCAP re-run `NOT_RUN` in Thi's environment), and PR #13 remains **OPEN / UNMERGED** on GitHub.

---

## 5. Scientific Validity Audit & Remaining Limitations

All scientific validity checks **PASSED**:
1. **No fabricated data or metrics:** Confirmed `data/raw/` has only S01/S04/S13 PCAPs and S01 `capture20110810.binetflow`. Full S13 Argus (`capture20110815-3.binetflow`) and S04 ICMP PCAP remain genuinely absent; S04 ICMP is not claimed beyond available captures.
2. **Strict `N/A` discipline:** All 9 cells in `cross_scenario_rule_matrix.csv` retain `N/A` for Precision, Recall, F1, and FPR due to 0 confirmed `From-Normal` HTTP controls, missing S13 Argus, and absent rule-specific adjudication verdicts.
3. **In-sample experimental disclosure:** Experimental R2 deltas (`+31` S01, `+94` S13) are explicitly labeled in-sample development results (`unvalidated`); no synthetic unit test result is presented as real-world detection performance.
4. **Attribution & safety:** S13 family attribution remains `Unconfirmed` (`Botnet-54`); no malware executable was exported or executed; no packet evidence was fabricated; TShark renders (`EVD-026..047`) are not represented as Wireshark GUI screenshots.

### Minor Non-Blocking Discrepancies Observed (Documentation / Edge Case Polish)
1. **Stale pre-fix test counts in `IMPLEMENTATION_HANDOFF.md` (`lines 17, 32`):** Still cite the earlier `179 passed` / `213 passed` counts in the checklist and log summary while line 36 links to `review_resolution.md` (`191 passed` / `225 passed, 11 subtests passed`). Recommend updating lines 17 and 32 before commit so handoff docs show consistent numbers.
2. **Pre-re-review status lines in `cross_scenario_detection.md` (`lines 53, 308`):** Line 53 still labels the Week 3 proposal `CHANGES_REQUIRED` (prior audit verdict), and line 308 notes `reports/week3/thi/cross_scenario_behavior_evidence.md chưa có` without noting that Thi's PR #13 (`ff9bd9c`) is now OPEN (unmerged) on GitHub. Recommend a 2-line sync before commit.
3. **Minor CLI edge case (`src/week3_cli.py:26`):** Running `label_coverage_report.py --scenario S99 --input <file>` without `--zeek-dir` or `--source-ip` triggers `Unknown scenario S99; provide explicit inputs` even though `--input` was supplied (workaround: pass `--source-ip` or `--outdir` with a configured scenario). Low impact; does not block acceptance.

---

## 6. Final Recommendation for Commit, `dev` Integration, and PR

Because the Week 3 implementation is **verified and accepted with documented limitations (`ACCEPTED_WITH_LIMITATIONS`)**, Quý can proceed to clean integration via the following exact, safe sequence (only after explicit user approval — NOT executed by this audit):

1. **(Optional 2-minute doc polish before staging):** Sync `IMPLEMENTATION_HANDOFF.md:17,32` (`191` / `225`) and `cross_scenario_detection.md:53,308` (update verdict to `ACCEPTED_WITH_LIMITATIONS` and note Thi PR #13 is open/unmerged at `ff9bd9c`).
2. **Selective staging ONLY (exclude the 4 legacy untracked files):**
   - **DO NOT stage:** `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`.
   - **Stage:**
     - `requirements-dev.txt`
     - `configs/week3_http_experimental.json`
     - `scripts/extract_week3_zeek.sh`
     - `src/week3_cli.py`, `src/analysis/week3_detection.py`, `src/analysis/week3_traffic.py`
     - `src/detection/{executable_ingress_detector,http_nonstandard_port,http_web_behavior_detector}.py`
     - `src/evaluation/{align_http_argus,label_coverage_report,normalize_http_alerts}.py`
     - `tests/test_week3_detection.py`, `tests/test_week3_review.py`
     - `reports/week3/quy/*.md`, `reports/week3/quy/detection_gap_cases.csv`, `reports/week3/quy/independent_audit/`
3. **Commit on `feature/dquy-week3`**, then **merge `origin/dev` (`6dd698c`) into `feature/dquy-week3`** (preserving history cleanly without force-push or rebasing shared commits).
4. **Re-run post-merge verification on the merged branch:**
   ```bash
   env -u PYTHONPATH .venv/bin/python -m pytest -q   # expect 225 passed, 11 subtests passed
   git diff --check
   ```
5. **Push `feature/dquy-week3` and open a PR targeting `dev`** (never `main`), tagging Lâm for integration review and referencing `handoff_to_lam.md`, `review_resolution.md`, and `FINAL_REVIEW.md`.

---

## Final Acceptance Decision

**`ACCEPTED_WITH_LIMITATIONS`**
