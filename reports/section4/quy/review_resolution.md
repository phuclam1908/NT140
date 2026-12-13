# Section 4 focused audit resolution

Behavioral-v1.1 is the focused follow-up to Antigravity's `ACCEPTED_WITH_LIMITATIONS` review of behavioral-v1. The independent acceptance applies to the preserved v1 snapshot. The revised configuration is [behavioral_v1_1.json](../../../configs/behavioral_v1_1.json), SHA-256 `0a488ba90d6b82d57ce33f7bb776b95b60a7e6d9491e3609979eb202f15e5e84`. The only configuration differences are the version string and the DNS duplicate-association window of 20 microseconds. Detection thresholds are identical.

| Finding | Status | Root cause, changes and remaining limits |
|---|---|---|
| AUD-S4-001 | RESOLVED | Exact JSON deduplication counted closely spaced rich and sparse DNS records as separate query observations. `dns_anomaly.py` now normalizes a narrow, isolated UDP pair pattern and reports ambiguous clusters. `behavioral_cli.py` exports both source lines and declares the revised DNS feature version. The new config and focused regressions pin and exercise the policy. Log-only association remains provisional and some capture duplicates remain unresolved. See the replay below. |
| AUD-S4-002 | RESOLVED | PR #17 keys each config by rule ID and requires exact lock equality in row bindings. The scope-specific lock is meaningful and retained. The v1.1 results provide separate capture and synthetic evaluator configs and cohort lists. Both passed the unmodified evaluator. A single invocation spanning different scopes still requires agreement with Lâm on how to register separate contract identities. |
| AUD-S4-003 | ACCEPTED_LIMITATION | Beaconing uses rounded population IAT statistics. Two S13 windows are sensitive to the SD convention and possible retry/split rows. The source and all beaconing features and decisions matched v1. Keep those windows in the review queue. |
| AUD-S4-004 | ACCEPTED_LIMITATION | Missing responder packet counts can yield UNKNOWN for a slow flow that a known rate would exclude. The isolated edge case remains outside this correction. All capture and synthetic flow features and decisions matched v1. |
| AUD-S4-005 | ACCEPTED_LIMITATION | PR #17 checks two declared non-null feature types per rule and canonical equality for the full feature object. The revised exports passed both checks. Broader type declarations require a separate schema revision. |
| AUD-S4-006 | RESOLVED | The four pre-existing unrelated untracked files remain outside the Section 4 diff. The three independent audit documents remain byte-identical. The staged diff is empty. |
| AUD-S4-L01 | ACCEPTED_LIMITATION | S01's legacy Zeek extraction lacks completion and PCAP sidecars. The known project capture and its historical derived inputs passed their hash checks. Extraction lineage remains source-reported. |
| AUD-S4-L02 | BLOCKED_BY_DATA | Full S13 Argus, the separate S04 ICMP PCAP, independent real-world benign controls and an independent hold-out remain unavailable. Synthetic controls exercise implementation behavior. |
| AUD-S4-L03 | BLOCKED_BY_DATA | Candidate target truth and complete alert, positive and negative universes remain uncertified. All capture outputs remain UNVERIFIED. C2 attribution, S04 target impact and S13 exfiltration remain unverified at the relevant units. S13 fast-flux and malware-family attribution remain UNCONFIRMED. |

## DNS reproduction and correction

Read the authorized Zeek inputs and grouped accepted DNS rows independently of the revised detector. S13 `dns.log` lines 1 and 2 share the directed tuple, `uid=Cxsfx84jtvw7xhAF3c`, transaction 6734, query and type. The records are 9 µs apart. Line 1 carries NOERROR and three answers. Line 2 has no response code or answer metadata. The v1 maximum response-code coverage in windows meeting both the query-volume and name-diversity minima was 0.50 for S01 and S13. S04 had zero windows meeting both minima. S01 also has 12,624 coarse size-two rich/sparse keys with gaps above 20 µs. Most of those gaps are tens to hundreds of milliseconds, so transaction-key collapse alone would discard potentially distinct retries.

The v1.1 normalizer runs after exact row deduplication and within the existing directed window. It checks UDP query-bearing records with the same UID, 16-bit transaction ID and original query spelling. It requires an isolated two-record cluster, a positive gap of at most 20 µs, valid numeric originator port/type/class and identical request fields. The earlier record must have a usable observed response code. The later record must have no response values and no affirmative response flags. The earlier record alone contributes to the normalized feature population. Raw accepted record counts and both line references survive. No response fields are copied or filled. Recognized numeric and named response-code contradictions stay unclassified.

Close clusters with equal timestamps, incomplete or conflicting request fields, multiple nearby records or unclear response patterns are retained and listed with reason and source lines. Incomplete UDP identities are counted separately. TCP records, queryless records, different identities, and same-key observations beyond the gap stay separate. The 20 µs bound is a conservative association policy informed by known duplicate examples, and request fingerprints are unavailable in `dns.log`. The [forensic cross-check](results_v1_1/forensic_dns_context.json) found a unique directed and timestamp-matched primary query with duplicate frames in Thương's catalog for every collapsed pair. This supports the capture-specific interpretation and leaves individual associations provisional.

| Scenario | Input DNS rows | Retained after grouping | Queries v1 → v1.1 | Collapsed pairs | Ambiguous clusters / rows | Known rcodes | Unknown rcodes v1 → v1.1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| S01 | 59,413 | 59,112 | 58,483 → 46,142 | 12,341 | 3,345 / 6,690 | 25,517 | 32,966 → 20,625 |
| S04 | 297 | 273 | 273 → 272 | 1 | 0 / 0 | 64 | 209 → 208 |
| S13 | 15,447 | 15,200 | 15,183 → 7,737 | 7,446 | 82 / 164 | 7,511 | 7,672 → 226 |
| Synthetic | 72 | 72 | 72 → 72 | 0 | 0 / 0 | 72 | 0 → 0 |

There were 60 incomplete UDP query identities in S01 and 72 in the existing synthetic controls, whose fixtures omit numeric query class or type. These observations stayed in their respective populations. Known rcode counts, NXDOMAIN counts and response-derived answer populations stayed the same. The normalization changed query frequency, coverage, repeated key counts, missing-field counts and some query-weighted means. Existing feature values changed in 1,315 S01 windows, 1 S04 window and 23 S13 windows. At least 70% response-code coverage is now reached in **16/176** qualifying S01 windows and **17/17** S13 windows, up from **0/190** and **0/17**. Capture windows still fail the lexical gate where the query volume and name-diversity minima are met. The unchanged CDN and resolver controls produced NO_ALERT. A focused bridged-style synthetic regression changed the DNS review decision from UNKNOWN at 50% coverage to ALERT at 100% coverage with exactly 24 visible responses in both versions. [Aggregate comparison](results_v1_1/comparison_to_v1.json) · [DNS data quality CSV](results_v1_1/dns_observation_comparison.csv)

## Capture and synthetic decision parity

Every scenario/module execution succeeded. Each cell shows `units / ALERT / NO_ALERT / UNKNOWN`. Outbound units each carry three rule decisions.

| Scenario | Beaconing | DNS anomaly | Outbound flow |
|---|---|---|---|
| S01 | 6,238 / 2 / 6,236 / 0 | 2,935 / 0 / 2,932 / 3 | 16,676 / 0 / 49,972 / 56 |
| S04 | 18 / 0 / 18 / 0 | 1 / 0 / 1 / 0 | 28 / 2 / 70 / 12 |
| S13 | 3,217 / 11 / 3,206 / 0 | 24 / 0 / 24 / 0 | 11,475 / 1 / 34,312 / 112 |
| Synthetic | 7 / 1 / 6 / 0 | 3 / 1 / 2 / 0 | 16 / 2 / 46 / 0 |

The v1.1 execution matrices matched v1 byte-for-byte. All original unit IDs and event IDs matched and every alert decision remained the same. All beaconing and outbound features, reasons and thresholds matched. The configuration and shared runner source changed, which intentionally yields new locks and new lock-bound alert IDs. Use `event_id` to join v1 and v1.1. DNS quality fields and association evidence are versioned through the rule contract as `section4-dns-v1.1`. Full differences for changed existing DNS features are indexed by `event_id` in the [Behavioral-v1.1 handoff archive](handoff_to_lam.md#download-and-verify-the-full-handoff) at `section4-behavioral-v1.1/reports/section4/quy/generated/dns_unit_comparison_v1.1.json`. [Capture matrix](results_v1_1/capture_execution_matrix.csv) · [Synthetic matrix](results_v1_1/synthetic_execution_matrix.csv)

## PR #17 contract arrangement

Register one contract per effective CIDR scope, profile and rule ID in a PR #17 config. S01, S04 and S13 share `147.32.0.0/16` and can be evaluated together. SYNTH uses an unrestricted originator scope with `originator_networks=[]` and requires a separate evaluation config and cohort list. The scope stays in each canonical hash, and the capture and synthetic dataset registries both bind the source log and adapter hashes. For other differing CIDRs or rule versions, run separate configs and ledgers. To use one invocation across different scopes, first agree with Lâm on distinct evaluator-facing rule IDs with matching versioned adapter rows and locks, or a revised evaluator interface that binds scope explicitly. Copying one scope's lock to rows from another scope breaks the contract.

Calling `score()` from the exact PR #17 commit `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` accepted **96,970** capture row bindings across 15 cohorts and **58** synthetic row bindings across five cohorts. Both development runs kept truth UNKNOWN and readiness BLOCKED_BY_DATA. As expected, a combined config failed rule-ID uniqueness and a synthetic row under a capture lock failed row lock binding. [Capture config](results_v1_1/capture_pr17_config.json) · [Capture cohorts](results_v1_1/capture_pr17_cohorts.json) · [Synthetic config](results_v1_1/synthetic_pr17_config.json) · [Synthetic cohorts](results_v1_1/synthetic_pr17_cohorts.json) · [Validator result](results_v1_1/pr17_validation.json)

## Reproduction and integrity

From the repository root, use fresh directories under the existing ignored report output root.

```bash
report=reports/section4/quy
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S01 --scenario S04 --scenario S13 --config configs/behavioral_v1_1.json \
  --out "$report/generated/captures-recheck-v1.1"
env -u PYTHONPATH .venv/bin/python -m scripts.section4_controls --out "$report/generated/controls-recheck-v1.1"
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario SYNTH --input-kind synthetic --zeek-dir "$report/generated/controls-recheck-v1.1" \
  --config configs/behavioral_v1_1.json --out "$report/generated/synthetic-recheck-v1.1"
env -u PYTHONPATH .venv/bin/python -m pytest -q tests/test_section4_behavioral.py
env -u PYTHONPATH .venv/bin/python -m pytest -q
sha256sum -c --quiet "$report/accepted_v1_snapshot.sha256"
sha256sum -c --quiet "$report/baseline_sources.sha256"
sha256sum -c --quiet "$report/historical_local_inputs.sha256"
git diff --check
```

- Focused suite **26 passed** in 0.50 s. Full suite **278 passed, 13 subtests passed** in 25.81 s. The first full collection found the preserved test snapshot as a duplicate. Renaming that copy with a `.snapshot` suffix preserved its bytes and let the requested command collect only the active test file.
- Compared the three DNS-only replays against the revised all-module run. The three pairs of rule contract, JSONL and CSV files matched byte-for-byte.
- Replayed `python -m src.analysis.week3_detection` for `baseline` and `experimental` on S01/S04/S13 and compared the CSVs to results_v1 with `cmp`. Both historical profiles matched byte-for-byte. HTTP, R2-v2, Week 2 and Week 3 source/report hashes passed.
- The [v1 preservation manifest](accepted_v1_snapshot.sha256) covers the exact source and test copies in `generated/accepted-v1-source`, the original runs and reports, and the independent replay and audit files. All 159 entries passed. The 368 pre-existing tracked files and 59 historical local inputs also passed. [Revised capture manifest](results_v1_1/capture_run_manifest.json) · [Revised synthetic manifest](results_v1_1/synthetic_run_manifest.json)

Runtime edits are limited to `src/detection/behavioral/dns_anomaly.py` and `src/behavioral_cli.py`. The follow-up also adds the v1.1 config, focused tests in the existing test file, this resolution, preservation checksums and compact results. Handoff updates link to the revised artifacts and retain the v1 account. No Git commits were created. The revised files are available for focused reviewer inspection.
