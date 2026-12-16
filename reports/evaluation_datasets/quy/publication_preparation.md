# Section 5 publication preparation

Current branch `feature/dquy-evaluation-datasets`. The fetched `origin/dev` and branch base are `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`. PR #20 remains separate at the fetched head `35b5111b00ac9985750bd8d43981634e9c5e25e5`. Independent technical acceptance remains `ACCEPTED_WITH_LIMITATIONS`.

## Sharing verification and publication status

Drive metadata for the evaluator, CTU6 and S13 Argus archives matched the accepted byte sizes and SHA-256 values on 2026-12-14 UTC. The review follow-up verified the three local archives against the accepted values. In the signed-out check, the folder redirected to Google sign-in and the three archive links returned HTTP 401. Drive returned HTTP 404 for the folder and all three archives under the connected account, leaving the current permissions and Drive archive checksums unverified. Reviewer download and checksum confirmation are pending. [Accepted archive sizes and checksums](handoff_to_lam.md#durable-packages-and-verification).

Before merge, verify that the folder and each archive have Restricted general access with Viewer permissions limited to designated reviewers. The owner distributes the links and checksum sidecars privately to those reviewers. The Lumma retention archive remains owner-only. [Restricted reviewer distribution](handoff_to_lam.md#restricted-reviewer-distribution).

Use the evaluator archive and its sidecar to rerun the packaged verifier. Exact detector replay uses the appropriate separately authorized dependencies. Fetch the Lumma exercise from its publisher for an external replay. The current report checksums cover the publication documentation. The accepted archive keeps the original report snapshot, evaluator inputs and receipts byte-for-byte. [Reproduction instructions](handoff_to_lam.md#durable-packages-and-verification) · [Official Lumma exercise](https://malware-traffic-analysis.net/2026/01/31/index.html).

## Disposition of independent findings

| Finding | Handoff disposition |
|---|---|
| AUD-S5-001 | Operationally resolved on the acquisition host. Verified durable archives preserve the authorized bytes and map the original volatile paths by SHA-256 and extraction ID. A portable evaluator rerun requires neither raw data nor the volatile acquisition paths. Reviewer download and checksum confirmation are pending. |
| AUD-S5-002 | Open for formal CTU6 RULE-006 registration. The frozen contract's UTC wording and the `timestamp_utc` column names are retained. The 60-second windows use the relative capture clock in 1970-epoch form. Absolute collection UTC is unverified. Lâm and Thương must document whether that basis is acceptable or a provider anchor is required. |
| AUD-S5-003 | Disclosed. The pre-output order is self-recorded. There is no immutable pre-run Git registration for this package. The frozen detector and configuration hashes match the original base. |
| AUD-S5-004 | Disclosed. The archived configs retain the original `c541a4038ed1f570f6944b23447c7b33ae7c0ac7` metadata field for receipt parity. The actual code base is pinned independently. Lâm can set active dev metadata when regenerating formal registration configs. |
| AUD-S5-005 | Addressed in the portable path map. It gives canonical Lumma documentation URLs without changing accepted source receipts or manifest hashes. |
| AUD-S5-006 | The publication inventory is explicit and scoped to this report directory. The four unrelated untracked files remain outside it. |
| AUD-S5-L01 | All 4,661 truths and verdicts remain `UNKNOWN`. Independent certification of alert, positive and negative universes is pending. Scientific metrics remain `BLOCKED_BY_DATA`. |
| AUD-S5-L02 | Malware 1 has a provider label/config disagreement. Malware 2 lacks complete labeled-log coverage. The CTU relative-clock limitation remains. Neither capture provides a certified high-originator-volume positive universe. The 263 benign RULE-006 `NO_ALERT` and 10 `UNKNOWN` predictions do not establish zero FPR. The `UNKNOWN` predictions reflect missing directional-byte data. |
| AUD-S5-L03 | Lumma remains a hold-out candidate. The host-selected slice has limited cleartext HTTP visibility and one valid `RULE-004` abstention for uncertain retransmission. The 425 decisions do not establish Recall. The owner-only capture/log preservation archive is outside the transfer set. |
| AUD-S5-L04 | Full S13 Argus is verified with a locally computed SHA-256. An official cryptographic checksum was unavailable. Thương's review of export timezone and directed-flow orientation is pending. Defer S13 Argus-based transaction labeling pending that verification. Lumma ZIP and extracted PCAP also use local cryptographic hashes. |
| AUD-S5-L05 | The original S01 Zeek inputs, their hashes and source-reported lineage remain preserved. S01/S13 R2-v2 remain development cohorts and use the accepted extractions and lock. |

The evaluator handoff is for the review team. It includes the network metadata and source references needed to review the accepted populations. Keep raw captures, complete logs and flow contents outside the Git publication set. The independent audit itself is preserved as evidence of what was accepted at the earlier checkpoint. [Independent findings](REVIEW_FINDINGS.md) · [Current handoff](handoff_to_lam.md).

## Original publication commit inventory

The original publication commit `917d8d84d8fe1cfbe94c53d455ceb41b7a320085` added these files.

```text
reports/evaluation_datasets/quy/README.md
reports/evaluation_datasets/quy/REVIEW_FINDINGS.md
reports/evaluation_datasets/quy/SHA256SUMS
reports/evaluation_datasets/quy/capture_inventory.csv
reports/evaluation_datasets/quy/cohort_selection.md
reports/evaluation_datasets/quy/dataset_manifest.csv
reports/evaluation_datasets/quy/evaluation_readiness.md
reports/evaluation_datasets/quy/feature_compatibility.csv
reports/evaluation_datasets/quy/final_acceptance_checklist.md
reports/evaluation_datasets/quy/handoff_to_lam.md
reports/evaluation_datasets/quy/independent_validation_report.md
reports/evaluation_datasets/quy/labeling_independence_review.md
reports/evaluation_datasets/quy/population_inventory.csv
reports/evaluation_datasets/quy/publication_preparation.md
reports/evaluation_datasets/quy/reviewer_input_notes.md
reports/evaluation_datasets/quy/rule_source_locks.json
reports/evaluation_datasets/quy/split_registry.json
```

## Original publication commit message

```text
docs(section5): finalize accepted evaluation dataset handoff
```

## Proposed PR description

**Summary**

- Document the independent technical acceptance of the CTU6 benign RULE-006 cohort, Lumma hold-out candidate and S01/S13 R2-v2 development cohorts.
- Provide the capture inventory, 65-row compatibility matrix, split and rule locks, population receipts, reviewer instructions and checksummed archive references.
- Record durable capture-derived evidence and full S13 Argus preservation. Preserve the relative-clock, provider-label and Argus timezone limitations.

**Verification**

- The unmodified Section 5 evaluator reproduced all 24 accepted receipt files from the extracted package. It processed 4,661 predictions across 12 cohorts, with 140 ALERT, 4,510 NO_ALERT and 11 UNKNOWN predictions.
- All ground truth remains UNKNOWN and all scientific metrics remain BLOCKED_BY_DATA. Independent truth and population certification are pending.
- Frozen source/configuration and historical artifact hashes, archive checksums, clean-checkout Markdown links and `git diff --check` were verified.

**Review handoff**

Lâm can use the evaluator archive to reproduce the accepted Section 5 intake before adjudication. Thương can use the Argus integrity receipt and evidence anchors to review orientation and timezone. The handoff records the accepted filenames, sizes, checksums and reproduction steps. Restricted links and checksum sidecars are distributed privately to designated reviewers. Drive permissions and reviewer download confirmation remain pending.
