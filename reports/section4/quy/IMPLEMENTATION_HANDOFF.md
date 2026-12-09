# Implementation handoff

## Behavioral-v1.1 audit follow-up

The [final independent review](final_review_v1_1.md) accepted behavioral-v1.1 with limitations. Its reference checks were **278 tests and 13 subtests passed**, **26 focused tests passed**, **27/27 capture module files byte-identical on independent replay**, **19,788/19,788 DNS pairs independently matched**, and **159/159 original snapshot**, **368/368 historical source**, and **59/59 historical local input** checks passed. The exports contain **96,970 capture decisions** and **58 synthetic decisions**.

Use `configs/behavioral_v1_1.json` for the revised DNS observation policy. The new runner defaults to this profile. Full outputs are in `generated/cross-scenario-v1.1/` and `generated/synthetic-v1.1/`, with compact snapshots and the PR #17 scope-specific evaluator configurations in [results_v1_1](results_v1_1/). See the [review resolution](review_resolution.md) for commands, observed deltas, integrity checks and finding status.

## Original behavioral-v1 handoff

The following record describes the historical checkpoint and its then-pending review. The current decision and scope are recorded above.

Owner Nguyễn Đình Quý. Work remains local on `feature/dquy-section4-behavioral` at `origin/dev@609a611e3e064387f2856630a20f4b30e78806df`. Remote PRs #14–16 and #18 were verified merged. PR #17 was fetched as a read-only review ref at `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033`. Independent Antigravity review and user publication approval are pending.

## Change inventory

| Files | Role |
|---|---|
| `src/behavioral_cli.py` | Scenario routing, execution states, fingerprints, rule contracts and exhaustive decision exports |
| `src/detection/behavioral/{__init__,common,beaconing,dns_anomaly,outbound_flow}.py` | Shared validated inputs and directed windows, connection timing, DNS transaction statistics, and directional payload/packet rules |
| `configs/behavioral_v1.json` | Frozen exploratory configuration |
| `scripts/{section4_controls,section4_summarize}.py` | Deterministic fixture generation and compact reproducibility outputs |
| `tests/test_section4_behavioral.py` | Fifteen focused cases covering positives, controls, direction, timestamp duplicates, response accounting, numeric features, configuration, malformed/empty/missing/unsupported input, schema and replay |
| `reports/section4/quy/{README,reuse_inventory,behavioral_detection_report,handoff_to_lam,output_schema,detection_gaps,IMPLEMENTATION_HANDOFF}.md` | Inventory, specifications, evidence, limitations and handoff |
| `reports/section4/quy/{baseline_sources,historical_local_inputs,config_lock}.sha256` | Pre-change tracked source/report hashes, available local input hashes and profile lock |
| `reports/section4/quy/results_v1/` | Compact execution matrices, input/source manifests, alert indexes, independent evidence review, regression CSVs, support-source checksums and SVG charts |

The existing JSON Lines reader, CSV writer, population IAT summaries, Shannon entropy implementation, scenario metadata, fingerprint helper and forensic evidence were reused. The raw/log data and full output datasets remain local in ignored directories. Pre-existing unrelated untracked files were left in place.

## Commands and measured verification

From the repository root, the inventory used `git fetch origin --prune`, `git rev-parse HEAD origin/dev`, a GitHub Pulls API status check, and `git fetch origin pull/17/head:refs/section4-review/pr17`. The commands below are the replay equivalents of the executed analysis commands. Choose a fresh value for `section4_run` each time. On a fresh checkout, use the recorded fixture input directory `generated/synthetic-input-v1` under this report root to reproduce the exact normalized synthetic file hashes. Alternate fixture locations change the evidence path field while preserving metadata hashes and evaluated IDs.

```bash
section4_run=reports/section4/quy/generated/reproduction-v1
sha256sum -c reports/section4/quy/config_lock.sha256
sha256sum -c --quiet reports/section4/quy/baseline_sources.sha256
sha256sum -c --quiet reports/section4/quy/historical_local_inputs.sha256
TZ=UTC capinfos -M -c -a -e data/raw/*/pcap/*.pcap

env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S01 --scenario S04 --scenario S13 --out "$section4_run/captures"
env -u PYTHONPATH .venv/bin/python -m scripts.section4_controls --out "$section4_run/controls"
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario SYNTH --input-kind synthetic --zeek-dir "$section4_run/controls" \
  --out "$section4_run/synthetic"
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S04 --out "$section4_run/s04-replay"
for module in beaconing dns_anomaly outbound_flow; do
  diff -rq "$section4_run/captures/S04/$module" "$section4_run/s04-replay/S04/$module"
done

for profile in baseline experimental; do
  env -u PYTHONPATH .venv/bin/python -m src.analysis.week3_detection \
    --scenario S01 --scenario S04 --scenario S13 --version "$profile" --out "$section4_run/http"
done
env -u PYTHONPATH .venv/bin/python -m scripts.section4_summarize \
  --capture-run "$section4_run/captures" --synthetic-run "$section4_run/synthetic" \
  --http-run "$section4_run/http" --out "$section4_run/summary"

env -u PYTHONPATH .venv/bin/python -m pytest -q
git diff --check
```

The S04 packet check streamed the verified local file to TShark over stdin after its direct path open returned a permission error. TShark selected frames 448, 449, 451 and 256169 and emitted only frame number, epoch, addresses, UDP ports and fragment offset.

```bash
set -o pipefail
cat data/raw/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap | \
  TZ=UTC tshark -n -r - -Y 'frame.number in {448,449,451,256169}' -T fields \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e udp.srcport -e udp.dstport -e ip.frag_offset
```

- Python 3.14.4. Pre-change suite **252 passed, 13 subtests passed** in 28.98 s. Final suite **267 passed, 13 subtests passed** in 25.61 s. Synthetic test replays and three S04 module output directories matched byte-for-byte.
- Historical inputs and the 368 tracked pre-change source/report files passed SHA-256 checks. Both historical HTTP profiles replayed locally. S01 T1571/R2/T1105 hits were 52/69/16 and 52/83/16. S13 hits were 87/45/20 and 87/57/20. S04 remained HTTP NOT_APPLICABLE. S13 alignment reported INPUT_MISSING as before. [Baseline CSV](results_v1/http_baseline_regression.csv) · [R2-v2 CSV](results_v1/http_experimental_regression.csv)
- All nine Section 4 capture/module executions succeeded. The capture output includes 96,970 decisions and 16 alert rows. The separate evidence mapping covers every alert row. The synthetic run includes 58 decisions and four expected hits. [Capture matrix](results_v1/capture_execution_matrix.csv) · [Synthetic matrix](results_v1/synthetic_execution_matrix.csv) · [Evidence review](results_v1/evidence_review.csv)
- The unmerged PR #17 evaluator accepted the generated rules and all 97,028 normalized adapter row bindings (S01 59,201, S04 103, S13 37,666, synthetic 58). The check called `validate_rules` and `validate_row` with UNKNOWN truth; it made no scoring claim.
- Full local outputs and logs are ignored by Git. The review changes are limited to new Section 4 files with no local commits beyond the dev checkpoint. Publication and merging remain pending independent review and approval.

Follow the [handoff to Lâm](handoff_to_lam.md) for normalized source binding and rule locks. The main independent review tasks are S01 extraction lineage, S04 count semantics and target impact, S13 candidate roles and missing Argus, rule-specific truth universes, and independently labeled controls.
