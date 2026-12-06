# NT140 Week 3 — Independent Technical Audit & Validation Report

- **Prepared by:** Independent Technical Reviewer (Network Security Research, Detection Validation, Software QA)
- **Target Work:** Week 3 implementation produced by Codex for Nguyễn Đình Quý (`feature/dquy-week3`)
- **Audit Date (UTC):** 2026-12-06
**Overall Acceptance Decision:** **`CHANGES_REQUIRED`** *(with quantitative 3×3 Precision/Recall/F1/FPR evaluation independently **`BLOCKED_BY_DATA`**)*

---

## 1. Executive Summary & Acceptance Decision

An independent, read-only technical audit and full experimental reproduction was performed on the NT140 Week 3 implementation in `/home/nguyendinhquy/NT140`. All three raw CTU-13 PCAPs (S01, S04, S13), the S01 Argus labeled-flow file, Zeek 9.0.1 extraction, the multi-scenario detection pipeline, traffic analytics, test suites, PR history (#1–#12), and packet-level forensic claims were independently checked without overwriting Codex's outputs or modifying core detector code.

### Key Verified Strengths
1. **Exact quantitative reproduction of baseline detections:**
   - **S01 (Neris):** `1,377` HTTP transactions (`1,236` UIDs), `52` T1571, `69` T1071.001, `16` T1105, `137` rule hits, `122` unique alerted transactions, `2` Week 2 MZ ledger matches, `1,336` direct + `41` overlap-only Argus associations — **100% count parity** with Week 2 and Lâm's PR #12.
   - **S04 (Rbot):** Verified `NOT_APPLICABLE` (`0` HTTP transactions) via fresh independent Zeek 9.0.1 extraction (`conn.log=191`, `dns.log=297`, `irc.log=12`, `http.log` absent) and TShark (`0` `http.request` frames), consistent with Thương's payload audit.
   - **S13 (Botnet-54, family unconfirmed):** `2,586` infected-origin HTTP transactions (`2,185` UIDs; `2,587` total minus `1` inbound open-proxy GET on `tcp/3389`), `87` T1571, `45` T1071.001, `20` T1105, `152` rule hits, `112` unique alerted transactions — **100% count parity** with Thương's `detector_outputs_S13`, with `transaction_id` properly prefixed `S13-HTTP-L...`.
2. **Baseline preservation:** All 21 of Lâm's `origin/dev` (PR #12) synthetic R2 boundary tests pass (`21/21`) against Codex's modified `http_web_behavior_detector.py`.
3. **Scientific discipline on metrics & attribution:** All 9 cells in `cross_scenario_rule_matrix.csv` legitimately report `N/A` for Precision/Recall/F1/FPR with rule-specific reasons; S04 is not fabricated as `0%` error; S13 keeps malware family attribution `Unconfirmed`.

### Why the Decision Is `CHANGES_REQUIRED` (Not `ACCEPTED`)
Despite strong methodological discipline and accurate detection counts, the audit identified **8 `HIGH`, 4 `MEDIUM`, and 1 `LOW` implementation/QA/documentation findings** in Codex's deliverables (see [`REVIEW_FINDINGS.md`](REVIEW_FINDINGS.md)), including:
- **Reproducibility break (`AUD-W3-001`):** Test suite depends on an ephemeral `/tmp/nt140-week3-test-deps` directory; clean `.venv` fails `unittest discover` with `ModuleNotFoundError: pytest`.
- **Confirmed analytical bug (`AUD-W3-002`):** `src/analysis/week3_traffic.py:93` drops `http_host` from HTTP timing group keys, merging 3 multi-host groups in S01 and 2 in S13 (producing a spurious `CV=0.282972 < 0.3` on S13 `173.192.170.88:80 /g1.php` across `www.lddwj.com` + `www.zkaoo.com`).
- **Residual S01 hardcoding in standalone CLIs (`AUD-W3-003`):** All 6 standalone detector/evaluation CLIs lack `--zeek-dir`, `--outdir`, `--scenario`, and `--argus-timezone`.
- **Overstated byte-parity claim (`AUD-W3-004`):** `IMPLEMENTATION_HANDOFF.md` claims byte-for-byte S01 baseline match, but `web_behavior_alerts.csv` (`60` vs `60.0`) and `http_argus_alignment_review.csv` (2,713 differing cells due to full binetflow row numbers and altered note text) are not byte-identical.
- **Untested experimental branch & edge-case bugs (`AUD-W3-005`):** Zero tests for `irregular_post_with_large_successful_responses_and_missing_ua`, plus `cv is None` gap and unguarded `int()` cast.
- **Skipped PCAP hash check when HTTP is present (`AUD-W3-007`)** and **branch 5 commits behind `origin/dev` with 4 stray untracked files (`AUD-W3-008`)**.

### Separation of Code Readiness vs Data Blockers (`BLOCKED_BY_DATA`)
Even after Codex resolves all `CHANGES_REQUIRED` defects, quantitative Precision/Recall/F1/FPR scoring across the 3×3 matrix remains **`BLOCKED_BY_DATA`** (`AUD-W3-014`) due to:
1. Unavailable full S13 Argus flow file (`capture20110815-3.binetflow`, 262.67 MB).
2. Zero confirmed `From-Normal` HTTP transactions in S01 (`0` in direct/overlap HTTP associations) and botnet-only PCAP scope in S04/S13.
3. Absence of an independent, rule-specific TP/FP/TN/FN adjudication ledger (including pending verdict on S13 `down.360safe.com/inst.exe` and other MIME/heuristic alerts).
4. Missing S04 ICMP PCAP (`botnet-capture-20110815-rbot-dos-icmp.pcap`) and pending teammate Week 3 deliverables (Thi's Week 3 report, Lâm's final integration report, Wireshark GUI screenshots).

---

## 2. Repository Provenance & Merged vs Unmerged Artifacts

| Artifact / Source | Branch / PR | Source Commit(s) | Status on `origin/dev` | Present in Local `feature/dquy-week3`? |
|---|---|---|---|---|
| Quý Week 1–2 detectors & evaluation | PR #4 (`feature/dquy`) | `eb70b38`, merge `742efdd` | Merged (`dev` & `main`) | Yes |
| Thương Week 1 forensics | PR #8 (`thuong/week1`) | `adc2586`, merge `fb797ea` | Merged | Yes |
| Thi Week 2 behavior evidence | PR #9 (`feature/thi-week2`) | `d43c9dd`, merge `4c08478` | Merged | Yes |
| Thương Week 2 DNS & connection map | PR #10 (`thuong/week2`) | `84e03f6`, merge `ffbf92b` | Merged | Yes |
| Thương Week 3 S04/S13 & alert validator | PR #11 (`thuong/week3`) | `8b90142`, merge `89162e8` | Merged | Yes (`HEAD = 89162e8`) |
| Lâm Week 2 validation, ID registry, PR #12 tests | PR #12 (`feature/lam-week2-validation`) | `a73efb0`, merge `6dd698c` | **Merged (`origin/dev`)** | **NO (5 commits behind)** |
| Codex Week 3 implementation & reports | Uncommitted working tree | `UNCOMMITTED` on `89162e8` | **Unmerged proposal** | Yes (dirty working tree) |
| Extended Week 2–3 plan DOCX | Local untracked file | SHA-256 `b463cdc4...dab1d` | Not tracked in Git | Untracked local file |

Full machine-readable provenance, file SHA-256 hashes, and tool versions are recorded in [`independent_audit/independent_run_manifest.json`](independent_audit/independent_run_manifest.json).

---

## 3. Independent Reproduction Results

All commands were executed independently using isolated output directory `reports/week3/quy/generated/independent_replay/` (leaving Codex's `reports/week3/quy/generated/verified/` untouched).

### 3.1 Input Integrity Verification
| Scenario | File | Verified Size (bytes) | Verified SHA-256 | Matches `configs/scenarios.json` & `datasets/dataset_manifest.csv`? | UTC Span (`capinfos -M`) | Packets |
|---|---|---:|---|---|---|---:|
| S01 | `botnet-capture-20110810-neris.pcap` | 58,266,506 | `b89cd593...5576a36` | Yes | `2011-08-10 09:01:40.475792` → `13:49:29.289628` | 323,154 |
| S01 Argus | `capture20110810.binetflow` | 386,629,271 | `be09f7f6...49be5430` | Yes (Week 1/2 ref) | Full router capture (2,824,636 flows) | — |
| S04 | `botnet-capture-20110815-rbot-dos.pcap` | 222,379,082 | `6cdc582e...2781ee8` | Yes | `2011-08-15 10:13:59.936948` → `11:20:10.945482` | 256,712 |
| S13 | `botnet-capture-20110815-fast-flux-2.pcap` | 114,572,014 | `b04dfbdc...ebfd372a` | Yes | `2011-08-15 15:17:05.350965` → `2011-08-16 07:35:10.798352` | 440,625 |

### 3.2 Baseline & Experimental Detection Reproduction
Detailed cell-by-cell comparison is in [`independent_audit/baseline_comparison.csv`](independent_audit/baseline_comparison.csv):

| Scenario | Reference (W2 / Thương) | Codex Baseline | Independent Replay Baseline | Independent Replay Experimental | Parity Verdict |
|---|---|---|---|---|---|
| **S01** | 1,377 tx · 52 / 69 / 16 · 122 unique | 1,377 tx · 52 / 69 / 16 · 122 unique | 1,377 tx · 52 / 69 / 16 · 122 unique | 1,377 tx · 52 / **100** / 16 · 122 unique | **Exact count match**; 2 CSVs not byte-identical to W2 (`AUD-W3-004`) |
| **S04** | 0 HTTP (`NOT_APPLICABLE`) | 0 HTTP (`NOT_APPLICABLE`) | 0 HTTP (`NOT_APPLICABLE`) | 0 HTTP (`NOT_APPLICABLE`) | **Verified `NOT_APPLICABLE`** via fresh Zeek 9.0.1 re-extraction + TShark |
| **S13** | 2,586 tx · 87 / 45 / 20 · 112 unique | 2,586 tx · 87 / 45 / 20 · 112 unique | 2,586 tx · 87 / 45 / 20 · 112 unique | 2,586 tx · 87 / **139** / 20 · **162** unique | **Exact count match**; `S13-HTTP-` IDs fixed; Argus `INPUT_MISSING` |

Between Codex's `verified/` directory and our independent replay directory, **29/33 baseline files** and **25/29 experimental files** were byte-for-byte identical; the only 4 differences in each mode were expected output-path strings in `S01/execution.log`, `S04/execution.log`, `S13/execution.log`, and `run_manifest.json`.

### 3.3 Regression & Test Suite Audit
Full results are recorded in [`independent_audit/regression_review.csv`](independent_audit/regression_review.csv):
- `PYTHONPATH=/tmp/nt140-week3-test-deps .venv/bin/python -m pytest -v`: **179 passed, 0 failed** (26.74s) — **caveat:** fails without ephemeral `/tmp/nt140-week3-test-deps` (`AUD-W3-001`).
- `.venv/bin/python -m unittest discover -s tests -v` (clean `.venv`): **FAILED (2 import errors)** due to missing `pytest` in `.venv`.
- `.venv/bin/python -m unittest tests/test_{align_http_argus,executable_ingress_detector,normalize_http_alerts,week3_detection}.py -v`: **10 passed, 0 failed** (0.197s).
- `origin/dev:tests/test_http_web_behavior_detector.py` (Lâm's PR #12 R2 boundary suite) against Codex's detector: **21 passed, 0 failed** (0.083s).

---

## 4. Scientific Methodology & Metric Readiness Audit

Full 9-cell audit is stored in [`independent_audit/metric_audit.csv`](independent_audit/metric_audit.csv):

1. **Ground truth provenance & unit compatibility:** CTU-13 Argus labels reside on router-wide bidirectional flows, whereas detector alerts reside on infected-VM Zeek HTTP transactions (`1,377` transactions across `1,236` UIDs in S01; `2,586` across `2,185` UIDs in S13). Separating `direct_unique_start` (`1,336` tx / `1,195` UIDs) from `overlap_association_only` (`41` tx / `41` UIDs) and rejecting multi-claimant Zeek connections (`ambiguous_multi_claim`) is methodologically sound.
2. **Timezone assumptions:** `Europe/Prague` is supported only for S01 (validated on Week 1's 53 HTTP-C2 pairs). S13 rightly refuses to assume `Europe/Prague` or `UTC` without full Argus verification (the 3.65 MB partial prefix matched 0 directed 5-tuples under both timezones).
3. **Rule-specific truth & denominator availability:** Flow-level `From-Botnet` does not prove every HTTP transaction is malicious C2 or malicious executable ingress (e.g., S01 includes `CTU_HTTP_AD` / Google Update; S13 T1105 includes 2 transfers of `down.360safe.com/inst.exe` requiring independent adjudication). `Background` is not confirmed benign, and confirmed `From-Normal` HTTP associations equal `0`. Therefore, **Precision, Recall, F1, and FPR are strictly `N/A` across all 9 cells**.
4. **In-sample leakage:** S01 was used to design Week 2 baseline rules, and S01 + S13 were used to design the Week 3 experimental T1071.001 rules (`AUD-W3-012`). Consequently, none of the experimental gains (+31 S01, +94 S13) represent out-of-sample generalization.
5. **Cross-scenario comparability caveat:** Capture durations differ by an order of magnitude (S01 `4.80 h`, S04 `1.10 h`, S13 `16.30 h`), and protocol availability differs fundamentally (S04 has zero HTTP). Normalizing rates per hour helps, but `week3_traffic.py` must fix host-merging (`AUD-W3-002`) and avoid displaying S04's HTTP rate as `0.0` (`AUD-W3-010`).

---

## 5. Packet Evidence Cross-Check Summary

Every key forensic claim in Section 6 was cross-checked read-only against the raw PCAPs using TShark 4.6.4 (no payloads exported or executed, no network calls). Full tabular log is in [`independent_audit/evidence_crosscheck.csv`](independent_audit/evidence_crosscheck.csv):

- **S01 HTTP-over-6667 gap (`INDEPENDENTLY_VERIFIED`):** `31` POST requests across `31` TCP streams (`-d tcp.port==6667,http`). Frame 2294/2297 (stream 88) returns `CB2=212.117.171.138:65500`, followed 45.851 ms later by SYN frame 2303 (stream 89). Thương's `33` `alerted_by_other_rule_only` reconciles exactly as `31` port-6667 CB2 + `2` port-888 `/list.php` requests (frames 267, 3909; below `min_requests=4`).
- **S01 executable-response candidates (`INDEPENDENTLY_VERIFIED`):** Frames 171/251 (stream 3) and 60845/60954 (stream 3265) (`shabi.coolnuff.com:2012/p/out/kp.exe`, 55,808 B, `4d5a9000...`); frames 718/899, 1744/1918, 2024/2241 (`nocomcom.com`, `MZ` prefix verified; `frame contains "nomcom"` = `0`). No endpoint execution proof exists in PCAP.
- **S04 IRC & UDP DoS (`INDEPENDENTLY_VERIFIED`):** Real IRC on `tcp/6667` (stream 1 frames 19, 34, 253, 261, 290, 354, 371, 448, 107926; reconnect stream 82 frame 256187; `12` Zeek `irc.log` records). Outbound UDP flood to `147.32.96.69:161` has `255,277` IP packets (`115,826` non-zero fragment offsets, frames 449–256169), `0` target responses, `0` TCP packets to target, and Zeek `orig_bytes=172,307,588` (`orig_pkts=115,218`). High outbound bytes reflect UDP DoS flooding, **not** data exfiltration.
- **S13 HTTP CB2 (`INDEPENDENTLY_VERIFIED`):** `44` POST requests across `44` TCP streams (`-d tcp.port==6667,http`); frame 1670/1673 (stream 88) returns `CB2=212.117.171.138:65500`, followed by SYN frame 1904 (stream 91). Shared destination does **not** prove shared malware family or operator.
- **S13 repeated `/ajax.php` (`INDEPENDENTLY_VERIFIED`):** `50` Zeek HTTP POST transactions to `91.220.0.52:80` (`897234kjdsf4523234.com`, empty UA, `CV=2.600688`, frame 1331 body `249,254` B). TShark returns `51` frames across `50` TCP streams because frame `186954` is an HTTP header quoted inside an ICMP error packet for stream `14714` (actual POST is frame `187121`) — directly demonstrating unit sensitivity.
- **S13 executable-like transfer (`INDEPENDENTLY_VERIFIED`):** Frame 7468 (stream 271, `88.perfectexe.com:88/bd.jpg`) raw TCP payload confirms `HTTP/1.1 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 55808`, body containing `MZ` + DOS stub + `PE\0\0` + `UPX0`/`UPX1`. All 20 Zeek T1105 events are `zeek_pe_mime` (including 2 `down.360safe.com/inst.exe` requiring verdict).
- **SOCKS5 tunnel limitations (`INDEPENDENTLY_VERIFIED` + `SOURCE_REPORTED`):** S01 frame 3216 (stream 89) and S13 frame 2600 (stream 145) confirmed `05 01 00 03 0c smtp.aol.com 02 4b`; S13 frame 5551 (stream 246) confirmed reverse HTTP `GET mail.live.com/default.aspx` inside SOCKS5 absent from Zeek `http.log` (aggregate 10 S01 / 61 S13 tunnel requests are source-reported by Thương); S13 frame 205371 (stream 16510) confirmed inbound open-proxy GET on `tcp/3389` (present in `http.log` line 387, excluded by infected-origin filter).
- **Capture duplication & Wireshark GUI status (`SOURCE_REPORTED_AND_MANIFEST_VERIFIED`):** Duplicate capture packet counts (S01 `97,742`, S04 `181`, S13 `138,676`) are source-reported by Thương and explain Zeek `dns.log` inflation vs deduplicated TShark queries. `evidence/thuong/manifest.json` explicitly labels `EVD-026..047` PNGs as redacted TShark renders, **not** Wireshark GUI screenshots.

---

## 6. Cross-Scenario Conclusions & Experimental Detector Review

1. **Attribution & Non-Overclaiming:** Correctly distinguishes S01 (`Neris`), S04 (`Rbot`), and S13 (`Botnet-54`, capture README `Probable Name: ?` → family `Unconfirmed`). Does not infer shared operator/family from shared CB2/PE endpoints, C2 solely from periodicity/repetition, exfiltration from S04 outbound bytes, or endpoint execution from HTTP transfer bytes.
2. **Experimental T1071.001 Review:** Baseline (`HTTP_WEB_BEHAVIOR_V1`) remained frozen as the default. The bare-hex parser fix is grounded in a real `parse_qsl` bug (`EVD-006/024/034`), though pooling across destinations (`distributed_bare_hex_post`) adds 0 unique alerted transactions on S01/S13 because T1571 already flags those 31/44 port-6667 transactions. The `irregular_post_with_large_successful_responses_and_missing_ua` heuristic adds +50 unique alerts on S13 (`/ajax.php`) but is heavily overfit to a single capture/group (`AUD-W3-012`) and lacks regression tests (`AUD-W3-005`). **Verdict:** Keep strictly experimental; do **not** promote to production/validated detector.

---

## 7. Group Integration Review

Full blocker register is in [`independent_audit/integration_blockers.csv`](independent_audit/integration_blockers.csv) (`INT-001`..`INT-009`). Key findings:
- **EVD-026..033 collision status:** Resolved by Lâm on `origin/dev` (`6dd698c`, PR #12 commit `4c54701`) by moving Lâm's 8 Week 2 evidence IDs to **`EVD-048..055`** (keeping `EVD-026..031` for S04, `EVD-032..040` for S13, `EVD-041..047` for S01 Thương). However, `feature/dquy-week3` has not yet synced with `origin/dev` (`INT-001`, `INT-002`).
- **Stale manifests & docs:** `README.md` and `reports/week1/lam/dataset_manifest.csv` still contain Scenario-05 (`Botnet-46`) and fabricated/stale S13 metadata (`botnet-capture-20110815-virut.pcap`, 150 MB, 562,301 pkts, SHA-256 `7a2f55...`, 03:52:12). Legacy `nomcom.com` remains in Week 1 docs (corrected in PR #12).
- **Pending group deliverables:** Thi's Week 3 cross-scenario behavior report/timeline, Lâm's Week 3 final integration reports, official `FND-NNN` numbers for Thương's `NF-08..NF-18`, S13 MZ ledger linkage to Quý's extraction, and Wireshark GUI screenshot disposition.

---

## 8. Actionable Correction List for Codex (Required Before PR Merge)

1. **`[HIGH]` Fix test reproducibility (`AUD-W3-001`):** Add `requirements-dev.txt` (pinned `pytest`, `scapy`), update `reports/week3/quy/README.md`, and eliminate `/tmp/nt140-week3-test-deps`.
2. **`[HIGH]` Fix `week3_traffic.py:93` host-merging bug (`AUD-W3-002`):** Add `http_host` to the HTTP timing group key and `beaconing_comparison.csv` schema; re-run traffic analytics and add a multi-host regression test.
3. **`[HIGH]` Expose multi-scenario CLI flags on standalone scripts (`AUD-W3-003`):** Add optional `--zeek-dir`, `--outdir`, `--scenario`, repeatable `--source-ip`, and `--argus-timezone` to the 6 Week 2 CLI modules while preserving Week 2 defaults.
4. **`[HIGH]` Correct byte-parity claim & float formatting (`AUD-W3-004`):** Pass `60.0` in `week3_detection.py:106` and update `IMPLEMENTATION_HANDOFF.md` to document exact per-file parity and `argus_row_number` file-scope differences.
5. **`[HIGH]` Add missing experimental tests & fix edge cases (`AUD-W3-005`):** Add positive/negative tests for `irregular_post_with_large_successful_responses_and_missing_ua`, `week3_traffic.py`, and `before_after.csv`; unify `experiment is not None`, safe `response_body_len` parsing, and `cv is None` handling.
6. **`[HIGH]` Enforce `pcap.sha256` validation unconditionally (`AUD-W3-007`):** Validate `logs/pcap.sha256` against `scenario["pcap_sha256"]` even when `http.log` is non-empty, and verify non-empty `capture_info.txt`.
7. **`[HIGH]` Clean branch & sync with `origin/dev` (`AUD-W3-008`):** After approval, sync `feature/dquy-week3` with `origin/dev` (`6dd698c`), remove/exclude the 4 stray untracked legacy files from commits, and verify all tests (including PR #12 tests) pass.
8. **`[MEDIUM]` Complete manifest, dynamic scenarios, S04 display, and `week3_traffic.py` overrides (`AUD-W3-009`..`AUD-W3-011`):** Add `git_dirty` and missing config/script hashes to `run_manifest.json`, unify Week 2 parameter constants, read scenario keys from `configs/scenarios.json`, surface alignment `EXECUTION_FAILED`, display S04 as `NOT_APPLICABLE` (not `0.0`), and honor `run_manifest.json` `zeek_dir` in `week3_traffic.py`.

---

## 9. Concise Handoff for Quý and Lâm

### For Nguyễn Đình Quý
- **Ready / Verified:** All three baseline detection runs (S01 `52/69/16`, S04 `NOT_APPLICABLE`, S13 `87/45/20`), independent Zeek S04 re-extraction, packet cross-checks, and the expanded 14-section Vietnamese report [`cross_scenario_detection.md`](cross_scenario_detection.md) are verified and grounded in real outputs.
- **Before opening the Week 3 PR:** Have Codex execute the 8-item correction list above, re-run verification into a clean output folder, decide whether to commit compact non-transaction summary CSVs outside gitignored `generated/` (so GitHub links resolve), and exclude the 4 legacy untracked files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`).

### For Nguyễn Lê Phúc Lâm (Integration & Final Evaluation)
- **Usable now for Week 3 integration:** Verified cross-scenario baseline alert counts, 3×3 metric-readiness matrix (`N/A` with reasons), gap taxonomy (`detection_gap_cases.csv`), packet cross-check ledger (`independent_audit/evidence_crosscheck.csv`), and integration blocker register (`independent_audit/integration_blockers.csv`).
- **Critical compatibility notes:**
  1. **Evidence IDs:** Canonical mapping on `origin/dev` (`EVD-026..031` = S04, `EVD-032..040` = S13, `EVD-041..047` = S01 Thương, `EVD-048..055` = S01 Lâm) is already collision-free; sync `feature/dquy-week3` with `origin/dev` before merge.
  2. **Week 2 `source_lock.json`:** Week 3 edits to the 6 modules in `src/detection/*` and `src/evaluation/*` intentionally change their git blobs vs pinned Week 2 commit `4c084785`; keep `--source-root` for Week 2 reproduction pointed at `4c084785`.
  3. **S01 `argus_row_number`:** Week 3 aligns against full `capture20110810.binetflow` (row numbers `675879`, etc.), whereas Week 2 used `neris_labeled_flows.csv` (row numbers `12`, etc.). Join across runs using `transaction_id` / `(5-tuple, timestamp)` rather than `argus_row_number` alone.
  4. **Data prerequisites to unlock Precision/Recall/F1/FPR:** Full S13 Argus (`capture20110815-3.binetflow` with verified timezone), independent benign HTTP controls, and rule-specific adjudication verdicts (including S13 `down.360safe.com/inst.exe`).
