# NT140 Week 3 — Final Acceptance Checklist

- **Target:** Week 3 Implementation for Nguyễn Đình Quý (`feature/dquy-week3`, verified merge commit `4f80c3c2d92bf43160880b0d20f22b2fc2e01d4e`)
- **Integration Reference:** `origin/dev` @ `6dd698c` (PR #12 merged); Thi PR #13 @ `ff9bd9c` (OPEN / UNMERGED)
- **Final Re-Review Date (UTC):** 2026-12-06
- **Final Decision:** **`ACCEPTED_WITH_LIMITATIONS`**. 13 findings resolved after local integration. `AUD-W3-014` and unsupported 3×3 metrics remain **`BLOCKED_BY_DATA`**.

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

## Part B — Post-Integration Verification

| ID | Item | Status | Evidence |
|---|---|---|---|
| INT-ACT-01 | Local integration from `origin/dev@6dd698c` | **PASS** | Merge `4f80c3c2d92bf43160880b0d20f22b2fc2e01d4e`. 226 tests and 11 subtests passed. Lâm’s tests and validation scripts unchanged against dev. |
| INT-ACT-02 | Exclude four legacy untracked files | **PASS** | The four pre-existing files remain untracked. Both whitespace checks passed. |
| DOC-ACT-01 | Final report, handoff and CLI polish | **PASS** | Acceptance and PR #13 status updated. New S99 explicit-input regression passed. |
| REPLAY-01 | Post-merge isolated replay | **PASS** | 12/12 alerts and matrices match all three historical runs byte-for-byte. S01 source-row equivalence rechecked at 1,377/1,377. |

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

**`ACCEPTED_WITH_LIMITATIONS`** — Local integration and validation complete. Publication awaits approval. Quantitative Precision/Recall/F1/FPR scoring remains **`BLOCKED_BY_DATA`**.
