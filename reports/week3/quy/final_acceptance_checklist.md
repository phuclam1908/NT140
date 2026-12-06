# NT140 Week 3 — Final Acceptance Checklist (Updated After Independent Re-Review)

- **Target:** Week 3 Implementation for Nguyễn Đình Quý (`feature/dquy-week3` @ `89162e8` + post-fix Codex work)
- **Integration Reference:** `origin/dev` @ `6dd698c` (PR #12 merged); Thi PR #13 @ `ff9bd9c` (OPEN / UNMERGED)
- **Final Re-Review Date (UTC):** 2026-12-06
- **Final Decision:** **`ACCEPTED_WITH_LIMITATIONS`** *(All 12 implementation/QA findings verified RESOLVED; branch sync with `origin/dev` pending at commit/PR step; quantitative 3×3 Precision/Recall/F1/FPR metrics remain **`BLOCKED_BY_DATA`**.)*

---

## Part A — Independently Verified & Accepted Work

| ID | Requirement | Status | Independent Re-Review Evidence |
|---|---|---|---|
| CHK-01 | Raw PCAP SHA-256 & UTC capture spans verified for S01, S04, S13 | **PASS** | Matches `configs/scenarios.json` and `datasets/dataset_manifest.csv` (`independent_audit/independent_run_manifest.json`) |
| CHK-02 | S01 baseline reproduced & matched against Week 2 (`1,377` tx, `52/69/16`, `122` unique, `2` MZ) | **PASS** | **6/7 CSVs byte-identical** to Week 2 (`web_behavior_alerts.csv` fixed to `60.0`); 7th CSV (`http_argus_alignment_review.csv`) proven **1,377/1,377** exact source-row provenance match between raw `capture20110810.binetflow` and Week 1 subset `neris_labeled_flows.csv` |
| CHK-03 | S13 baseline reproduced vs Thương (`2,586` tx, `87/45/20`, `112` unique, `S13-HTTP-` IDs) | **PASS** | 12/12 transaction matrix & alert CSVs byte-identical across `verified/`, `review-resolution/`, and `final_rereview_replay/` |
| CHK-04 | S04 HTTP absence verified independently (`NOT_APPLICABLE`, not fabricated zero error) | **PASS** | Fresh Zeek 9.0.1 extraction (`conn=191`, `dns=297`, `irc=12`, no `http.log`) + TShark `0` HTTP; blank rate/deltas in CSVs and `N/A (NOT_APPLICABLE)` in `traffic_rates.png` |
| CHK-05 | Reproducible test environment without `PYTHONPATH` / `/tmp` hacks (`AUD-W3-001`) | **PASS** | `requirements-dev.txt` pins `pytest==9.2.0` & `scapy==2.8.0`; `env -u PYTHONPATH .venv/bin/python -m pytest -q` → **`191 passed`** (`25.75s`) |
| CHK-06 | Corrected 6-tuple HTTP timing grouping with `http_host` (`AUD-W3-002`) | **PASS** | S13 `/g1.php` cleanly splits to `www.lddwj.com` (`166`, **CV=`0.314962`**) & `www.zkaoo.com` (`7`, **CV=`1.185255`**); spurious `0.282972` removed |
| CHK-07 | Multi-scenario routing across all 6 standalone CLIs (`AUD-W3-003`) | **PASS** | Shared `src/week3_cli.py` adds `--scenario`, `--zeek-dir`, `--outdir`, repeatable `--source-ip`, `--argus-timezone`, `--experiment`, `--input`; Week 2 defaults preserved |
| CHK-08 | Experimental R2 regression coverage & edge-case safety (`AUD-W3-005`) | **PASS** | `validate_experiment()`, safe `response_bytes()`, exact `2xx` check, explicit `cv is None` rejection; `tests/test_week3_review.py` passes all 12 tests |
| CHK-09 | Unconditional `pcap.sha256` verification & non-empty `capture_info.txt` (`AUD-W3-007`) | **PASS** | Verified in `week3_detection.py:86-94` and `test_nonempty_http_rejects_wrong_capture` |
| CHK-10 | Complete provenance manifest, dynamic scenarios, LF summary CSVs, and `week3_traffic.py` override support (`AUD-W3-009`..`011`, `013`) | **PASS** | `git_dirty`, `experimental_config`, all 9 source hashes, `WEEK2_PARAMETERS` single source of truth, LF verified on all 6 summary CSVs, `EXECUTION_FAILED` reason surfaced |
| CHK-11 | Isolated `origin/dev@6dd698c` integration compatibility (no collision with `tests/test_http_web_behavior_detector.py`) | **PASS** | Isolated archive overlay passed **`225 passed, 11 subtests passed`** (`23.54s`); `git diff --check` passed; canonical IDs (`FND-004..006`, `EVD-026..047`, `EVD-048..055`) preserved |
| CHK-12 | Scientific validity, packet cross-checks & Thi PR #13 alignment | **PASS** | All 9 matrix cells `N/A`; S13 family `Unconfirmed`; experimental explicitly in-sample/unvalidated; Thi PR #13 (`ff9bd9c`, OPEN/UNMERGED) cross-checked with 0 contradictions |
| CHK-13 | Complete 14-section Vietnamese report & zero broken links (`AUD-W3-006`) | **PASS** | All 9 markdown docs in `reports/week3/quy/` verified `0` broken links |

---

## Part B — Remaining Integration & Minor Documentation Actions (At Commit / PR Time)

| ID | Item | Status | Classification | Action Required Before PR Merge |
|---|---|---|---|---|
| INT-ACT-01 | Sync `feature/dquy-week3` (`89162e8`) with `origin/dev` (`6dd698c`, PR #12) (`AUD-W3-008`) | **PARTIAL** | Integration defect (intentionally deferred during read-only review) | Commit Week 3 files cleanly, merge `origin/dev` into `feature/dquy-week3`, re-run `env -u PYTHONPATH .venv/bin/python -m pytest -q` (expect `225 passed, 11 subtests passed`), then push & open PR to `dev`. |
| INT-ACT-02 | Exclude 4 legacy untracked files from Week 3 commit (`AUD-W3-008`) | **PARTIAL** | Integration hygiene | Do NOT stage `README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, or `reports/week2/quy/handoff_to_lam.md`. |
| DOC-ACT-01 | Minor doc sync in `IMPLEMENTATION_HANDOFF.md:17,32` & `cross_scenario_detection.md:53,308` | **MINOR** | Documentation defect (non-blocking) | Optional pre-commit sync: update pre-fix `179`/`213` counts to `191`/`225`, update verdict reference to `ACCEPTED_WITH_LIMITATIONS`, and note Thi PR #13 is open/unmerged at `ff9bd9c`. |

---

## Part C — Remaining Data & Methodology Limitations (`BLOCKED_BY_DATA` / Outside Code Scope)

| ID | Limitation | Status | Classification | Reason |
|---|---|---|---|---|
| BLK-01 | S13 Argus flow alignment & timezone verification | **BLOCKED_BY_DATA** | Missing input data | Full `capture20110815-3.binetflow` (262.67 MB) not available locally; 3.65 MB prefix had 0 directed matches |
| BLK-02 | Precision, Recall, F1, FPR for all 9 (rule × scenario) cells | **BLOCKED_BY_DATA** | Missing input data | 0 confirmed `From-Normal` HTTP controls; no independent rule-specific TP/FP/TN/FN adjudication ledger; S04 HTTP `NOT_APPLICABLE` |
| BLK-03 | S04 ICMP DoS coverage evaluation | **BLOCKED_BY_DATA** | Missing input data | `botnet-capture-20110815-rbot-dos-icmp.pcap` not available in dataset tree |
| BLK-04 | Out-of-sample generalization of experimental T1071.001 heuristics (`AUD-W3-012`) | **LIMITATION** | Scientific methodology limitation | Experimental thresholds were developed on S01/S13; require independent hold-out and benign automated POST API controls before any promotion |
| BLK-05 | Group-wide Week 3 closure (merge Thi PR #13, Lâm final reports, `NF-08..18` `FND` IDs, stale repo `README.md`/Week 1 manifest, Wireshark GUI screenshots) | **OPEN_TEAM** | Team integration dependencies | Outside Quý's solo PR scope; tracked in `independent_audit/integration_blockers.csv` |

---

## Final Acceptance Decision

**`ACCEPTED_WITH_LIMITATIONS`** — Ready for selective commit, `origin/dev` merge, and PR to `dev` (following Section 6 of [`FINAL_REVIEW.md`](FINAL_REVIEW.md)), with quantitative 3×3 Precision/Recall/F1/FPR scoring transparently documented as **`BLOCKED_BY_DATA`**.
