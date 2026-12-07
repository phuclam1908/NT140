# NT140 — Independent Review of R2-v2 Experimental Enhancement

- **Review Date (UTC):** 2026-12-06
- **Branch / Accepted Checkpoint:** `feature/dquy-week3` @ `96fbf8a055dfdb584082a4b66d1218f32ed6a833` (uncommitted R2-v2 working-tree diff on top of `96fbf8a`)
- **Scope Audited:** `src/detection/http_web_behavior_detector.py`, `configs/week3_http_experimental.json`, `tests/test_week3_detection.py`, `tests/test_week3_review.py`, `reports/week3/quy/r2_v2_notes.md`
- **Isolated Verification Directory:** `reports/week3/quy/generated/r2_v2_independent_review/`
- **Decision:** **`ACCEPTED_WITH_LIMITATIONS`**

> **Policy Compliance:** No core detector logic was modified during this review. No commit, push, merge, rebase, or PR creation was performed.

---

## 1. Independent Verification of Reported Claims

All claims in [`r2_v2_notes.md`](r2_v2_notes.md) were independently reproduced using isolated output directory `reports/week3/quy/generated/r2_v2_independent_review/` and verified against both Codex's `generated/r2-v2.wdJ1l8/` and accepted checkpoint `96fbf8a` snapshots (`generated/final-integration.tAMf6p/` and `generated/final_rereview_replay/`):

| Scenario | HTTP tx | R2 Groups (v1 → v2) | R2 Hits (v1 → v2) | Added / Removed vs v1 | Unique Alerted (v1 → v2) | All Added Covered by T1571? | R2 Hits at `96fbf8a` Exp (Δ v2 vs `96fbf8a`) |
|---|---:|---:|---:|---:|---:|---|---:|
| **S01** | 1,377 | 3 → **6** | 69 → **83** | **+14 / 0** | 122 → **122** (+0) | **Yes (14/14)** | 100 (**−17** pooled CB2) |
| **S04** | 0 (`NOT_APPLICABLE`) | 0 → 0 | 0 → 0 | 0 / 0 | 0 → 0 | N/A | 0 (0) |
| **S13** | 2,586 | 4 → **7** | 45 → **57** | **+12 / 0** | 112 → **112** (+0) | **Yes (12/12)** | 139 (**−82**: −32 pooled CB2, −50 `/ajax.php`) |

- **Added R2-v2 groups (all `repeated_long_hex_query` on `tcp/6667`, path `/`):**
  - **S01 (+14):** `61.167.116.133:6667` (`n=5`, 5 unique hex), `61.17.216.4:6667` (`n=5`, 5 unique hex), `61.150.114.216:6667` (`n=4`, 4 unique hex).
  - **S13 (+12):** `200.171.4.222:6667` (`n=4`, 4 unique hex), `217.34.4.225:6667` (`n=4`, 4 unique hex), `61.167.116.133:6667` (`n=4`, 4 unique hex).
- **Byte-level parity verified:**
  - Across **S01, S04, and S13**, baseline `web_behavior_alerts.csv`, `http_transaction_alert_matrix.csv`, and `http_alerts_long.csv` are **100% byte-identical** to accepted checkpoint `96fbf8a` snapshots.
  - Across **S01, S04, and S13**, R1 (`nonstandard_http_port_alerts.csv`) and R3 (`executable_ingress_{events,candidates}.csv`) outputs are **100% byte-identical** across baseline, R2-v2 experimental, and accepted `96fbf8a` snapshots.
  - Independent R2-v2 experimental outputs (`web_behavior_alerts.csv`, `http_transaction_alert_matrix.csv`, `http_alerts_long.csv`) are **100% byte-identical** to Codex's `generated/r2-v2.wdJ1l8/` on S01 and S13.
- **Complete regression suite & hygiene:**
  - `env -u PYTHONPATH .venv/bin/python -m pytest -q`: **`239 passed, 11 subtests passed`** in `26.18s` (exit `0`), preserving all 21 of Lâm's PR #12 R2-v1 boundary tests.
  - `git diff --check` (and `git diff --check 96fbf8a`): **PASS** (exit `0`).

---

## 2. Focused Technical Audit Findings

1. **Bare-hex parsing & safeguards (`PASS`):** `query_features(..., include_bare=True)` retains `parse_qsl(parsed.query, keep_blank_values=True)` for named queries, validates bare tokens directly from `raw_query = uri.split("#", 1)[0].partition("?")[2]` so literal tabs/newlines are not silently stripped by `urlsplit`, and enforces all v1 group thresholds (`n >= 4`, `hex_ratio >= 0.75`, `unique_hex >= 3`). Raw query tokens are not exported into CSV outputs.
2. **Strict Host & endpoint isolation (`PASS`):** Cross-destination pooling (`distributed_bare_hex_post` from `96fbf8a`) was completely removed. Groups remain strictly keyed by `(src_ip, dst_ip, dst_port, proto, http_host.lower(), uri_path)`. Verified by `test_bare_hex_respects_exact_group_boundaries` (4 requests on `target.example` alert; 3 on `other.example` and 3 on a second destination IP do not pool or alert).
3. **High-CV POST condition & missing vs observed blank UA (`PASS` with practical caveat):**
   - Signal `irregular_post_with_large_successful_responses_and_blank_ua` uses `"blank_ua": isinstance(ua, str) and not ua.strip()`. An absent Zeek JSON `"user_agent"` field (`None`) evaluates to `False`; only an explicitly observed empty/whitespace string evaluates to `True`.
   - Does **not** trigger solely on blank UA: simultaneously requires `cv > max_post_cv` (> `0.8`, ≥ 2 positive IATs), `post_count >= max(min_post_requests, 10)`, `post_ratio >= max(min_post_fraction, 0.8)`, `>= 3` POSTs with exact `200..299` status and safe `response_bytes >= 131072`, and `blank_ua_fraction >= 0.8`. Absent `status_code` or `response_body_len` contributes zero positive evidence.
4. **Synthetic test coverage (`PASS`):** `test_irregular_post_evidence` covers 11 cases (`irregular` positive + baseline-negative assertion; benign-like `browser`, `small`, `few_posts`, `post_fraction`; malformed/degenerate `invalid_size`, `coincident`, `invalid_status`; missing metadata `absent_ua`, `absent_status`, `absent_size`). `test_invalid_bare_hex`, `test_hex_group_thresholds`, and `test_bare_hex_respects_exact_group_boundaries` (including 20 benign `GET /health?build=...` requests) all pass.
5. **S13 `/ajax.php` manual-review status (`PASS`):** Direct inspection of `data/processed/scenario-13-virut/zeek/http.log` confirms all `50` POST `/ajax.php` rows have `status_code=200`, `5` rows have `response_body_len >= 131072` (`249254`, `209051`, `208837`, `208752`, `208707` B; remaining 45 are `25` B), and **`0/50` contain the `user_agent` key**. Under R2-v2, `/ajax.php` produces `0` automated hits and rightly remains a manual-review candidate.
6. **Comparison vs checkpoint `96fbf8a` experimental (`VERIFIED`):** Compared to `96fbf8a` experimental, R2-v2 removes `distributed_min_destinations` / `distributed_bare_hex_post` (−17 S01, −32 S13 low-count CB2 hits), renames `irregular_post_min_missing_ua_fraction` → `irregular_post_min_blank_ua_fraction` and signal `..._missing_ua` → `..._blank_ua` (−50 S13 `/ajax.php` hits), and tightens `post_count`/`post_ratio` floors to `max(v1, experimental)`. Total unique alerted transactions drop from `162` to `112` on S13 (matching baseline) and stay `122` on S01.
7. **Historical artifact integrity & staleness risk if published:**
   - **Currently untouched:** `git diff --name-only 96fbf8a` confirms **zero** accepted Week 3 reports, handoff docs, or audit CSVs were modified.
   - **Docs that would become stale if R2-v2 is committed/published directly as `--version experimental` without doc updates:**
     - `reports/week3/quy/cross_scenario_detection.md` (lines 104–105, 265, 270, 272, 275 — still describe `distributed_bare_hex_post`, `..._missing_ua`, and `+31` / `+94` / `162` unique).
     - `reports/week3/quy/handoff_to_lam.md` (line 5 — cites `+31` S01 and `+94` S13 experimental hits).
     - `reports/week3/quy/IMPLEMENTATION_HANDOFF.md` (line 16 — cites `+31` S01 and `+94` S13).
     - `reports/week3/quy/review_resolution.md` (line 26 — cites `168/246` experimental total hits).
     - Historical audit snapshots (`FINAL_REVIEW.md`, `independent_validation_report.md`, `REVIEW_FINDINGS.md`, `independent_audit/{baseline_comparison,metric_audit}.csv`) reflect checkpoint `96fbf8a` and should remain immutable as historical records rather than being rewritten.
8. **Claim discipline (`PASS`):** `r2_v2_notes.md` accurately states that all added R2 hits were already flagged by T1571 (`+0` unique alerted transactions), keeps results strictly in-sample, avoids C2 attribution from CV, and computes no TP/FP/TN/FN or Recall claims.

---

## 3. Remaining Limitations & Discrepancies

- **No implementation discrepancies found:** Independent verification matched every reported number (`69 → 83`, `45 → 57`, `+14 / +12`, `0` removed vs v1, `1,323/1,351/1,377` S01 and `2,536/2,568/2,586` S13 Zeek field presence counts, `239 passed, 11 subtests passed`).
- **Limitation 1 — High-CV blank-UA branch has 0 real-capture triggers on Zeek JSON:** Direct check of all `3,963` infected-origin Zeek `http.log` rows (`1,377` S01 + `2,586` S13) shows **`0` records with an explicit empty `""` `user_agent`** (Zeek omits the JSON key when clients omit the `User-Agent` header). While this conservatively avoids equating missing metadata with blank UA, it means the high-CV branch is currently validated only on synthetic fixtures.
- **Limitation 2 — Experimental in-sample status & zero unique alert gain:** All `+14` (S01) and `+12` (S13) hits overlap T1571 (`+0` unique alerted transactions), are in-sample observations on development captures, and remain `unvalidated` pending hold-out captures, benign automated HTTP controls, and rule-specific adjudication (`Precision/Recall/F1/FPR` remain `N/A`).
- **Limitation 3 — Publication hygiene:** If R2-v2 is committed on top of `96fbf8a` (as a separate follow-up commit/PR), update the live experimental summaries in `cross_scenario_detection.md` and `handoff_to_lam.md` (or explicitly cross-reference `r2_v2_notes.md` as superseding `96fbf8a`'s experimental mode) so published docs match `--version experimental`. Continue excluding the 4 legacy untracked files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`).

---

## Final Decision

**`ACCEPTED_WITH_LIMITATIONS`**
