# Handoff to Lâm

## Behavioral-v1.1 handoff

**Current accepted version** `behavioral-v1.1` · **Final decision** `ACCEPTED_WITH_LIMITATIONS`. The full handoff archive contains all 96,970 capture and 58 synthetic decisions, the original v1 outputs and source snapshot, and ready-to-run PR #17 ledger inputs. [Final independent review](final_review_v1_1.md)

### Download and verify the full handoff

Download `NT140-Section4-Behavioral-v1.1-handoff.tar.zst` (42,494,245 bytes). Its SHA-256 is `d59f4852ca821f7177dde1b87591bfbe244d53fa4bbfe39595e8b49bc0b7602d`. [Download the archive from Google Drive](https://drive.google.com/file/d/1gZPYfn7YpWtpofj6rI-Vq_3zv2VzMPQR/edit)

From the download directory, verify the compressed archive against the expected digest.

```sh
archive=NT140-Section4-Behavioral-v1.1-handoff.tar.zst
printf '%s  %s\n' 'd59f4852ca821f7177dde1b87591bfbe244d53fa4bbfe39595e8b49bc0b7602d' "$archive" |
  sha256sum --check --strict
```

If you have the original `NT140-Section4-Behavioral-v1.1-handoff.tar.zst.sha256` sidecar alongside the archive, you can also run `sha256sum --check --strict "$archive.sha256"`.

After the archive checksum passes, extract it into a fresh directory with `tar` and `zstd` installed. From the extracted root, verify all 234 entries in `SHA256SUMS`. The final command exits successfully without output when all checks pass.

```sh
handoff_dir=$(mktemp -d)
tar --zstd -xf "$archive" -C "$handoff_dir" &&
  cd "$handoff_dir/section4-behavioral-v1.1" &&
  sha256sum --check --strict --quiet SHA256SUMS
```

### Access the evaluation inputs

Open `section4-behavioral-v1.1/HANDOFF.md` from the extraction destination, or `HANDOFF.md` from the extracted root. Run the evaluator commands in that guide from the extracted root so all registered paths resolve. Use the capture and synthetic PR #17 configurations in separate invocations. Both passed row binding with their scope-specific locks.

| Scope | PR #17 configuration | Packaged inputs relative to the extracted root |
|---|---|---|
| Capture | [Capture config](results_v1_1/capture_pr17_config.json) | `evaluation/capture_cohorts.json`, `evaluation/capture_ledger.csv`, and normalized adapter CSVs under `reports/section4/quy/generated/cross-scenario-v1.1/` |
| Synthetic | [Synthetic config](results_v1_1/synthetic_pr17_config.json) | `evaluation/synthetic_cohorts.json`, `evaluation/synthetic_ledger.csv`, and normalized adapter CSVs under `reports/section4/quy/generated/synthetic-v1.1/` |

Use `evaluation/capture_evidence_crosswalk.csv` to trace capture alerts to evidence and exact evaluator CSV records. For synthetic detector replay, the packaged `conn.log` and `dns.log` are under `reports/section4/quy/generated/synthetic-input-v1.1/`. For capture detector replay, follow `HANDOFF.md` and restore the required raw inputs from the authorized project sources listed in `external_dependencies.json`. Verify restored files against their recorded hashes in `EXTERNAL_SHA256SUMS`. The packaged normalized inputs are sufficient to run the evaluator.

The DNS feature version is `section4-dns-v1.1`. Its `query_count` uses a conservative normalized observation population while source counts and ambiguous associations remain present. Join v1 and v1.1 by `event_id` because alert IDs are lock-specific. See the [review resolution](review_resolution.md) for the exact scope agreement needed for a mixed-scope invocation, source hashes and remaining truth limitations.

The five rules use populated, fixed UTC windows keyed by scoped Zeek originator, responder, responder port and transport.

| Rule | Module and decision | Unit |
|---|---|---|
| RULE-004 | Beaconing. Periodic connection starts, assessed through positive inter-arrival gaps, spread, burst and response checks. | 3,600 s endpoint window |
| RULE-005 | DNS Anomaly. Query volume and diversity, response-code coverage, NXDOMAIN rate and long/high-entropy labels. | 3,600 s endpoint window to configured DNS ports |
| RULE-006 | Suspicious Outbound Flow. Observed aggregate originator payload volume. | 60 s connection-start endpoint window |
| RULE-007 | Suspicious Outbound Flow. Sustained high originator packet activity with low reply packet ratio within a connection. | 60 s connection-start endpoint window |
| RULE-008 | Suspicious Outbound Flow. Repeated payload transfers with originator-side byte asymmetry. | 60 s connection-start endpoint window |

`unit_id` identifies the directed window against the exact source input. `event_id` identifies the rule decision within it. Both are stable across v1 and v1.1 on the same inputs. Use the archived alert crosswalk to link the original evidence mapping to v1.1 alerts. Each `alert_id` reflects the rule lock for its version.

S01 extraction lineage remains source-reported. Full S13 Argus and S04 ICMP PCAP are unavailable. The project lacks independently adjudicated real-world benign controls, certified complete truth universes and an independent hold-out. S13 malware family and fast-flux remain UNCONFIRMED, and exfiltration remains UNVERIFIED. Different CIDR scopes require separate configs or agreement with Lâm on a mixed-scope interface. Precision, Recall, F1 and FPR remain N/A. [Limitations and acceptance checks](final_review_v1_1.md)

## Original behavioral-v1 handoff

Nguyễn Đình Quý · Section 4 · schema `section4-v1` · profile `behavioral-v1`.

| Module ID | Actual rules | Unit and direction |
|---|---|---|
| `beaconing` | RULE-004 periodic connection-start review | 3,600 s endpoint window, scoped originator → responder |
| `dns_anomaly` | RULE-005 multi-signal DNS failure/lexical review | 3,600 s endpoint window, query originator → configured resolver port |
| `outbound_flow` | RULE-006 high volume, RULE-007 sustained packet activity, RULE-008 repeated asymmetric transfer | 60 s endpoint start window, scoped originator → responder |

## Files for integration

- [Configuration and lock](config_lock.sha256) plus [effective configuration](../../../configs/behavioral_v1.json).
- [Output schema](output_schema.md) and [limitations](detection_gaps.md).
- [Capture manifest](results_v1/capture_run_manifest.json) and [synthetic manifest](results_v1/synthetic_run_manifest.json), with rule-source, config, input and output hashes. [Support source hashes](results_v1/support_sources.sha256) cover fixture generation and report snapshots.
- Full local source outputs at `generated/cross-scenario-v1/{S01,S04,S13}/{beaconing,dns_anomaly,outbound_flow}/{units.csv,units.jsonl,rule_contracts.json}`. All 40,612 populated capture module windows yield 96,970 rule decisions, including both determinate decisions and UNKNOWN. Reproduce locally from the [commands](IMPLEMENTATION_HANDOFF.md) and verify hashes against the capture manifest.
- Synthetic source outputs under `generated/synthetic-v1/SYNTH/`, with metadata generated from [section4_controls.py](../../../scripts/section4_controls.py). Synthetic controls have a distinct scenario and manifest input kind.
- [Capture execution matrix](results_v1/capture_execution_matrix.csv), [alert index](results_v1/capture_alert_index.csv) and [separate evidence mapping](results_v1/evidence_review.csv). The small alert index is for navigation. The full normalized sources establish the evaluated universe.

## Register with PR #17

Use `source_adapter=normalized_csv` from each generated `rule_contracts.json`. All observed windows use the exact frozen width, including capture-edge windows. The normalized file contains the required `event_id,timestamp_utc,end_timestamp_utc,direction,detection_unit,alert_status,rule_lock_id,feature_values` columns and original IDs and evidence references. The typed feature schema in the rule contract lists stable non-null fields. Extra nullable feature values remain in the parsed object and are cross-checked against the original adapter by the evaluator. The full definitions are in [output_schema.md](output_schema.md).

Register the exact PCAP and derived Zeek hashes from the manifest. For cohorts that use a common capture hash as `dataset_sha256`, also register the specific derived-log and adapter-source hashes so a row resolves to exactly one extraction. Register the normalized CSV path and hash for the intended repo root. Set `source_record=csv_record:N` using the actual CSV position, where the first data row is 2. Preserve `event_id` for joins and `alert_id` for original hits. Keep one cohort per scenario and rule within a given split. Treat these familiar CTU captures as development/exploratory until the team certifies another split.

The code/config and source metadata produce the lock exactly as PR #17 specifies. The runtime file contains the frozen rule contracts. To add evaluation-specific rule fields that affect a lock such as development dataset hashes, retain the detector originals and create a versioned normalized derivative with its recomputed lock in every corresponding row. Record both adapter hashes. Keep the unit, boundaries, direction and source feature bytes logically equivalent.

The fetched PR #17 code at `b7b4a326771f6e03f99955f5f9b0a1ca9f60c033` accepted all 97,028 decision rows in an UNKNOWN-label binding check with `validate_rules` and `validate_row`. Each decision's independent verification remains `UNVERIFIED`. For S04, the evidence mapping supports one observed connection and two corresponding rule candidates. The mapping supplies review context for the other alert rows as well. Finish independent unit-level adjudication with Thi/Thương, including an explicit truth source, frame/stream or flow references, split and reviewer rationale for any labeled row. The handoff contains no scored confusion matrix or performance metrics.
