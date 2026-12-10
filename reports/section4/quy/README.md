# NT140 Section 4 behavioral detection

Nguyễn Đình Quý · `feature/dquy-section4-behavioral` · `origin/dev@609a611e` · 2026-12-09.

The offline runner analyzes existing Zeek connection and DNS metadata. It emits candidate rule decisions, including negative and indeterminate decisions, with source line references. **Behavioral-v1.1 is the current accepted implementation** (`ACCEPTED_WITH_LIMITATIONS`). Behavioral-v1 is the historical independently reviewed version. [Final independent review](final_review_v1_1.md) · [Review resolution](review_resolution.md)

| Deliverable | Contents |
|---|---|
| [Reuse inventory](reuse_inventory.md) | Historical baseline, input schemas and PR #17 interface |
| [Behavioral detection report](behavioral_detection_report.md) | Frozen thresholds, capture provenance, measured results and forensic comparison |
| [Output schema](output_schema.md) | Identifiers, windows, counts, definitions and statuses |
| [Detection gaps](detection_gaps.md) | Unsupported behavior, observation limits and outstanding evidence |
| [Handoff to Lâm](handoff_to_lam.md) | Dataset/source registration and normalized adapter fields |
| [Implementation handoff](IMPLEMENTATION_HANDOFF.md) | Files, commands, regression evidence and review status |
| [Behavioral-v1.1 results](results_v1_1/) | Current capture and synthetic matrices, manifests, DNS audit comparison and separate PR #17 input configurations |
| [Behavioral-v1 results](results_v1/) | Historical matrices, manifests, alert indexes, evidence mapping and charts |

## Run from the repository root

```bash
env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S01 --scenario S04 --scenario S13 \
  --config configs/behavioral_v1_1.json \
  --out reports/section4/quy/generated/capture-replay-v1.1

env -u PYTHONPATH .venv/bin/python -m src.behavioral_cli \
  --scenario S04 --module outbound_flow \
  --config configs/behavioral_v1_1.json \
  --zeek-dir data/processed/scenario-04-rbot/zeek \
  --out reports/section4/quy/generated/flow-replay
```

Use repeatable `--module beaconing|dns_anomaly|outbound_flow` to select modules. The default runs all three. Registered scenarios resolve log paths and source networks through `configs/scenarios.json`. Use `--conn-log` or `--dns-log` to override one input and `--source-network` to replace the observation CIDRs. Log overrides apply to one scenario per command. Unregistered scenarios with explicit input default to all originators. Every run needs a fresh output directory.

The Section 5 archive supplies the full evaluated-unit exports, locked evaluation inputs and the exact historical v1 source snapshot. Full outputs are also kept locally under the ignored `generated/` directory. Select `configs/behavioral_v1.json` explicitly to use the historical feature policy with the current runner. For byte-identical historical contracts and alert IDs, use the archived original source snapshot. [Reproduction and handoff](handoff_to_lam.md)
