# NT140 — Section 5 Evaluation Dataset Final Technical Acceptance Checklist

- **Audit date:** 2026-12-14 (UTC)
- **Repository / Branch / Base:** `phuclam1908/NT140` · `feature/dquy-evaluation-datasets` @ `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`
- **PR #20 reference inspected (read-only):** `origin/feature/lam-independent-s04-review` @ `35b5111b00ac9985750bd8d43981634e9c5e25e5`
- **Overall technical acceptance status:** **`ACCEPTED_WITH_LIMITATIONS`**

---

## Acceptance Criteria Matrix

| # | Audit Area & Criterion | Status | Independent Verified Evidence |
|---|---|---|---|
| 1 | Inventory, scope, zero tracked edits, & read-only PR #20 check | **PASS** | `git diff --stat c29d29a` empty (0 tracked modifications); 12/12 `SHA256SUMS` & 169/169 `local-output.sha256` OK; PR #20 (`35b5111b`, 17 files) inspected read-only without duplication or overwrite. |
| 2 | Official sources, sizes, checksums, & acquisition receipts | **PASS_WITH_NOTE** | 25/25 `dataset_manifest.csv` rows verified on disk (0 mismatches); CTU Zenodo MD5s & MCFP PCAP hashes match; MTA size/CRC & local SHA-256 verified. Minor URL hygiene (`AUD-S5-005`) and volatile `/tmp` path portability (`AUD-S5-001`) noted. |
| 3 | PCAP metadata, collection dates, & relative-clock provenance | **PASS_WITH_CAVEAT** | 7/7 PCAP binary headers, packet/truncation counts, durations, and 7/7 offline Zeek 9.0.1 extractions (51/51 logs) verified. Zero fabricated UTC on 3 relative-clock CTU captures; `clock_basis` preserved everywhere. Inherited `"UTC fixed window"` `aggregation_scope` wording flagged (`AUD-S5-002`). |
| 4 | CTU-IDSEVAL-6 labeling independence & truth granularity | **PASS** | Independently verified Malware 1 config/artifact mismatch (no `Multicast`/`Windows` in config, 0 `CC` in log), Malware 2 coverage gap (`28,225` rows + 2 blanks ending at `431,974.7 s` vs `185,506` fresh Zeek rows / `3,006,684.7 s` + malformed `192.168.113`), Benign 1 single-MAC (`08:00:27:52:f4:11`) corroboration & 0 TCP/UDP rows on excluded IPv6s. No automatic truth assigned or manufactured. |
| 5 | P0 benign `RULE-006` (`CTU6-BENIGN-1:RULE-006`) reproduction | **PASS_WITH_NOTE** | Recomputed lock `b34b900b...` & frozen `configs/behavioral_v1_1.json` match. Independently reproduced **273/273** windows (**0 `ALERT`**, **263 `NO_ALERT`**, **10 `UNKNOWN`**) with 0 diffs on IDs, features, source records (`csv_record:2..274`). All 10 `UNKNOWN`s verified as valid missing-`orig_bytes` abstentions (7 TCP `S0` / 27 rows + 3 UDP `SF` / 3 rows). FPR stays `BLOCKED_BY_DATA`; `NO_ALERT` not inferred as `TN`. Pre-output selection self-recorded (`AUD-S5-003`). |
| 6 | Candidate positive universe (`malware-1`, `malware-2`) review | **PASS** | Independently verified neither malware capture supports a `RULE-006` positive universe (max window `orig_bytes`: `56,622` B in Malware 1, `1,092` B in Malware 2 vs `10,485,760` B threshold; heavy missing `orig_bytes`; relative clocks; label flaws). Capture infection context kept strictly separate from event-level target truth (`AUD-S5-L02`). |
| 7 | Lumma hold-out (`MTA-LUMMA-2026-01-31`) integrity & 9-rule replay | **PASS_WITH_NOTE** | PCAP SHA-256 `f755444d...` & `10.1.21.58/32` scope (87 port-80 packets, 6 request frames `24500/24601/24614/25270/25286/25298`) verified. Zero code/threshold drift from `c29d29a`. Independently reproduced all 9 profiles / **425 decisions** (**0 `ALERT`**, **424 `NO_ALERT`**, **1 `UNKNOWN`**) with 100% parity. 1 `RULE-004` `UNKNOWN` verified as `UNCERTAIN_RETRANSMISSION` (`2/17` coincident starts). TLS (111)/QUIC (3)/DCE-RPC (3,598) opacity preserved; zero alerts not treated as zero Recall/FN (`AUD-S5-003`, `AUD-S5-L03`). |
| 8 | R2-v2 adapters (`S01`, `S13`) provenance & matrix parity | **PASS** | Independently verified S01 (**1,377** decisions, **83** `ALERT`, +14 vs baseline) and S13 (**2,586** decisions, **57** `ALERT`, +12 vs baseline), exact byte parity with accepted R2-v2 matrices (`d2481a81...`, `0816bb88...`), exact historical lock `794babae...`, `output_version=r2-v2`, `source_adapter=normalized_csv`, no baseline substitution. Detector-output prerequisite satisfied; S01 legacy lineage noted (`AUD-S5-L05`). |
| 9 | Full S13 Argus (`capture20110815-3.binetflow`) verification | **PASS** | Independently verified HTTP 200 `Content-Length`, exact **`262,668,288` B**, **`1,925,149` records** (15 cols, 0 width errors), locally calculated SHA-256 `d1d8aaea...` distinguished from absent provider hash, gzip SHA-256 `c95f2e30...`. Timezone remains `UNVERIFIED` (`PENDING_THUONG`; 0 UTC / 1 `Europe/Prague` hypothesis anchor); no flow-to-HTTP truth propagation (`AUD-S5-L04`). |
| 10 | Unmodified evaluator intake & parity (`scripts/lam_evaluation.py`) | **PASS_WITH_NOTE** | Executed across all 3 bundles into `mktemp -d`: **4,661** predictions, **12** cohorts, **140 `ALERT`**, **4,510 `NO_ALERT`**, **11 `UNKNOWN`**, **4,661/4,661** truth/verdict `UNKNOWN`, all Precision/Recall/F1/FPR `N/A`, **0** confusion matrices, **0** byte-parity diffs vs stored receipts. Stale inherited `base_commit` noted (`AUD-S5-004`). |
| 11 | Frozen locks, historical preservation, & regression suite | **PASS** | 37/37 `rule_source_locks.json` hashes OK; 493/493 tracked + 59/59 local inputs + 159/159 v1 snapshot hashes OK; `check_source_bindings.py` OK; `PYTHONPATH=. .venv/bin/pytest -q`: **333 passed, 25 subtests passed**; `unittest`: 111 tests OK. |
| 12 | Git hygiene & publication exclusions | **PASS_WITH_NOTE** | `git diff --check` clean; 0 CRLF / trailing whitespace / missing EOF newline; 22/22 markdown links valid; `.gitignore` excludes `reports/**/generated/`, PCAPs, Argus gz, bulk datasets. 4 pre-existing unrelated untracked files must remain excluded when staging (`AUD-S5-006`). |
| 13 | Independent truth, population certification, & scientific metrics | **BLOCKED_BY_DATA** | Properly un-scored pending independent human adjudication (Lâm/Thi/Thương) and `lam-evaluation-population-v1` certification (`AUD-S5-L01`). |

---

## Separate Conclusions Summary

1. **Dataset acquisition and integrity:** **VALIDATED (with documented source/storage limitations)** (`AUD-S5-001`, `AUD-S5-005`, `AUD-S5-L04`).
2. **Frozen detector outputs:** **VALIDATED** (100% independent reproduction across all 12 cohorts / 4,661 decisions).
3. **Evaluator compatibility:** **VALIDATED** (100% acceptance and byte-parity receipt reproduction under unmodified `scripts/lam_evaluation.py`; minor metadata notes `AUD-S5-002`, `AUD-S5-004`).
4. **Independent truth readiness:** **BLOCKED_BY_DATA / PENDING_HUMAN_REVIEW** (`AUD-S5-L01`).
5. **Population certification:** **PENDING_HUMAN_REVIEW** (`ARTIFACT_CENSUS_VERIFIED`, `independent=false`; all 3 universes `complete=false`).
6. **Scientific metric readiness:** **BLOCKED_BY_DATA** (Precision, Recall, F1, FPR = `N/A` across all 12 cohorts).
7. **Publication and handoff readiness:** **ACCEPTED_WITH_LIMITATIONS** (ready for explicit-path commit/PR and external archive handoff after addressing operational items 1–2 below).

---

## Required Actions Before Publication, Handoff, and Scoring

1. **Before staging/committing to Git:** Stage only explicit paths under `reports/evaluation_datasets/quy/` (leaving `generated/` ignored) and exclude the 4 unrelated untracked workspace files (`README_DAY7.md`, `README_T1105.md`, `docs/an toàn mạng 2-3_extend.docx`, `reports/week2/quy/handoff_to_lam.md`) (`AUD-S5-006`).
2. **Before external handoff to Lâm/Thi/Thương:** Archive `/tmp/nt140-evaluation-datasets/` (respecting MTA Lumma's no-redistribution notice) together with `reports/evaluation_datasets/quy/generated/` into persistent checksummed external storage so reviewers can verify `input_sha256` and exact Zeek 9.0.1 logs across hosts/reboots (`AUD-S5-001`).
3. **During Lâm's formal cohort registration:** Update `base_commit` from inherited `c541a403...` to the active `dev` commit (`AUD-S5-004`) and explicitly record the acceptance/rejection decision on relative-clock 60-second windowing for `CTU6-BENIGN-1:RULE-006` (`AUD-S5-002`).
4. **Before generating any Section 5 metrics:** Complete independent unit-level ground-truth review (Lâm, Thi, Thương), resolve S13 Argus timezone (`PENDING_THUONG`) without propagating flow labels into HTTP truth, certify `alert`/`positive`/`negative` universes in reviewer-signed `lam-evaluation-population-v1` manifests, and acquire/certify matched positive-universe evidence for `RULE-006` (`AUD-S5-L01`..`L04`).
