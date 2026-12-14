# Handoff to Lâm

From Nguyễn Đình Quý for Section 5, based on `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5` on `feature/dquy-evaluation-datasets`.

## Durable packages and verification

The evaluator archive contains the accepted snapshot, including the original handoff and original checksums. This working handoff records the later packaging step. AUD-S5-001 is resolved on the acquisition host. The three packages and the separately stored Argus file are in the owner-accessible directory `/home/nguyendinhquy/NT140-section5-handoff/`.

| Artifact and exact path | Bytes | SHA-256 |
|---|---:|---|
| `/home/nguyendinhquy/NT140-section5-handoff/NT140-Section5-Evaluation-handoff.tar.zst` | 1,142,862 | `f3384d763cb0a2c0c72a2dd6c0c2f2887671a9f7e86e2f55e27c90fe118d5092` |
| `/home/nguyendinhquy/NT140-section5-handoff/dependencies/NT140-Section5-CTU6-dependencies.tar.zst` | 56,926,792 | `afec3a47e73f805d81be4140099521a03c4ef66cde55a856e9d3019145eacc8e` |
| `/home/nguyendinhquy/NT140-section5-handoff/dependencies/argus/capture20110815-3.binetflow.gz` | 54,920,195 | `c95f2e307b09e2af0481ddd63e8fc48ab43e3dc744ed26082142bde5310f1f31` |
| `/home/nguyendinhquy/NT140-section5-handoff/private/NT140-Section5-Lumma-local-retention.tar.zst` | 24,283,071 | `b36a1831f3119c928d5d2d190dc41c589c71915d13c9181b6b605886715e8641` |

The Lumma private retention archive stays on the acquisition host. Obtain Lumma data from the provider for any external replay. Exact historical S01/S13 extraction logs remain under the original checkout's ignored `data/` tree and require an authorized project copy for replay on another host. Evaluator-only reproduction needs neither set of raw files nor any original temporary path. The package contains `HANDOFF.md`, `DEPENDENCIES.md`, `dependency_paths.csv`, and a verifier that invokes the unmodified evaluator. [Official Lumma exercise](https://malware-traffic-analysis.net/2026/01/31/index.html).

From the directory with the evaluator archive and sidecar, run:

```sh
sha256sum -c NT140-Section5-Evaluation-handoff.tar.zst.sha256
umask 077
work=$(mktemp -d)
mkdir "$work/review"
zstd -dc NT140-Section5-Evaluation-handoff.tar.zst | tar -xf - -C "$work/review"
cd "$work/review"
sha256sum -c ARCHIVE_SHA256SUMS
python3 verify_handoff.py --out "$work/rerun"
```

The isolated evaluation reproduced 24 receipt files byte-for-byte. It observed 4,661 predictions across 12 cohorts, including 140 `ALERT`, 4,510 `NO_ALERT` and 11 `UNKNOWN`. All ground truth and verdicts remain `UNKNOWN`. Precision, Recall, F1 and FPR are `N/A`.

### Verified Google Drive files

Drive listed all three archives and their checksum sidecars in the shared folder on 2026-12-14 UTC. The archive file sizes and SHA-256 metadata match the accepted local packages in the table above. Use the sidecars from the folder and verify the downloaded bytes before extraction. [Section 5 Drive folder](https://drive.google.com/drive/folders/1ETS32DsuhDiXx9OSFSC2UiSUvTlZ8aIe?usp=drive_link).

| Archive | Bytes | SHA-256 |
|---|---:|---|
| [Evaluator handoff](https://drive.google.com/file/d/1jG_lQznnxKGjJH3y_Hc_am_HKWz9jWrq/view) | 1,142,862 | `f3384d763cb0a2c0c72a2dd6c0c2f2887671a9f7e86e2f55e27c90fe118d5092` |
| [CTU6 dependencies](https://drive.google.com/file/d/1OEzmOEM6PLDL5TJzWE5k3Em3A_FcGhUY/view?usp=drivesdk) | 56,926,792 | `afec3a47e73f805d81be4140099521a03c4ef66cde55a856e9d3019145eacc8e` |
| [S13 Argus](https://drive.google.com/file/d/1PamNgurSudNqQiJzntkpJTC_6f530ars/view) | 54,920,195 | `c95f2e307b09e2af0481ddd63e8fc48ab43e3dc744ed26082142bde5310f1f31` |

At verification, Drive reported Editor access for anyone with the link on the folder and all three archives. This setting is broader than the reviewer-only distribution intended for the dependency package. Publication requires the owner to confirm the access scope. Delivery to reviewers and their verification remain pending. The Lumma retention archive remains owner-only and was absent from the shared folder. [Official Lumma exercise](https://malware-traffic-analysis.net/2026/01/31/index.html).

The publication revision refreshes report `SHA256SUMS`. The accepted evaluation archive and its embedded `ARCHIVE_SHA256SUMS`, original report snapshot and evaluator receipts retain their original bytes. The [publication preparation](publication_preparation.md) lists the exact commit inventory and audit dispositions.

I inspected PR #20 read-only at `35b5111b00ac9985750bd8d43981634e9c5e25e5`, including its reports, 28-window RULE-006 manifest, header-only independent truth and eight proposal rows across RULE-006/007. Its score-ready decisions await reviewers. The existing S04 published-artifact observations and conditional results stay within their existing development scope. The new preparation concerns separate capture and rule populations. [PR #20](https://github.com/phuclam1908/NT140/pull/20).

1. Begin with the [CTU6 benign RULE-006 proposal](cohort_selection.md), its 273-window census and the local `generated/ctu-p0/blind-window-review.csv`. It preserves stable IDs and source evidence for complete review. The adapter's 1970-epoch dates represent the PCAP's relative clock. Scope registration and independent negative certification are open. Review the separate malware capture evidence before registering any positive universe.
2. Import the S01 and S13 development R2-v2 populations from `generated/r2-v2/`. They are 1,377 and 2,586 transactions respectively, bound to the existing experimental lock and native experimental matrix. Each has its own reviewer input and population manifest. The groups' typed timing, POST, response and long-hex observations are included as evidence. Use the `evaluator-config.json`, `evaluator-cohorts.json` and `evaluator-ledger.csv` in this folder together.
3. Keep `generated/lumma-holdout/` on its registered hold-out split. It contains separate behavioral and HTTP outputs, nine all-unit populations, reference packet anchors and evaluator receipts. Independently review exact HTTP semantics and limitations from encrypted traffic and the host-selected slice.
4. Give Thương the compressed full S13 Argus input and `generated/argus/integrity-and-tuple-review.json`. Ask for original export timezone and directed tuple confirmation. Use full file offsets and source records in the receipt. Preserve original Argus labels at flow level.

The [population inventory](population_inventory.csv) gives normalized source and manifest hashes. [Reviewer input notes](reviewer_input_notes.md) describe the semantic work needed. Current evaluator receipts all show `BLOCKED_BY_DATA` with no scores. A reviewer-signed population manifest and appropriate independently confirmed universes are needed before any metric can be regenerated. The artifact census manifests are review inputs and use their own schema.

## Reproduce evaluator intake

Run at the NT140 repository root. The local output directories carry the effective contracts for their scope.

```bash
for cohort in ctu-p0 lumma-holdout r2-v2; do
  root="reports/evaluation_datasets/quy/generated/$cohort"
  .venv/bin/python scripts/lam_evaluation.py \
    --config "$root/evaluator-config.json" \
    --cohorts "$root/evaluator-cohorts.json" \
    --ledger "$root/evaluator-ledger.csv" \
    --out "$(mktemp -d)"
done
```

The complete local inventory and commands are in the [package README](README.md). The packet captures, Zeek logs, endpoint mappings and Argus file remain local artifacts.
