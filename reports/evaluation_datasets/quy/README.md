# NT140 evaluation datasets

Section 5 preparation by Nguyễn Đình Quý on `feature/dquy-evaluation-datasets`, merged dev base `c29d29acfc220bb2c331b750f1a1ab7f0c3552e5`.

The package delivers a 273-window CTU-IDSEVAL-6 benign RULE-006 candidate, 3,963 historical R2-v2 development transactions for S01/S13, and 425 detector decisions over nine rule populations for the registered Lumma hold-out candidate. All 4,661 predictions passed the merged evaluator's source and feature checks with truth pending. The full S13 Argus export was acquired and verified for separate forensic review.

| File | Contents |
|---|---|
| [dataset_manifest.csv](dataset_manifest.csv) | Official URLs, licenses, citations, acquisition UTC, sizes and checksums |
| [capture_inventory.csv](capture_inventory.csv) | Six CTU identities and Lumma, packet bounds, source clock, actual UTC where available, collection environment and truncation |
| [labeling_independence_review.md](labeling_independence_review.md) | Actual published flow labels and config evidence, ambiguities and circularity |
| [feature_compatibility.csv](feature_compatibility.csv) | Required, observed and missing fields by dataset/rule, truth granularity and metric scope |
| [split_registry.json](split_registry.json) | Capture identity and purpose, including the pre-output hold-out registration |
| [rule_source_locks.json](rule_source_locks.json) | Pre-run SHA-256 values, historical rule IDs and effective external contracts |
| [population_inventory.csv](population_inventory.csv) | Complete predictions by rule and capture, adapter/manifest hashes and evaluator receipt paths |
| [cohort_selection.md](cohort_selection.md) | First P0 choice, before its detector predictions |
| [evaluation_readiness.md](evaluation_readiness.md) | Integrity, features, output, truth, certification and metric status |
| [reviewer_input_notes.md](reviewer_input_notes.md) | Independent review evidence and remaining decisions |
| [handoff_to_lam.md](handoff_to_lam.md) | Review order and evaluator reproduction |
| [SHA256SUMS](SHA256SUMS) | Checksums of the tracked-ready package contents |

## Local data and reconstruction

The Zenodo CTU-IDSEVAL-6 v1 record was published June 29, 2026 under CC BY 4.0. Cite Sebastian Garcia, Veronica Valeros and Gomaa Alya, *CTU-IDSEVAL-6: A Labeled Network Dataset for the Evaluation of Intrusion Detection Systems*, DOI `10.5281/zenodo.21027042`. The six captures span collection dates in 2017, 2018 and 2026. The three earlier source clocks are relative. The local capture inventory distinguishes dates and timestamp types. The Lumma publisher released the exercise on January 31, 2026 and its trace is from January 27. [CTU-IDSEVAL-6](https://zenodo.org/records/21027042), [Lumma exercise](https://malware-traffic-analysis.net/2026/01/31/index.html).

- Raw source archives and extracts are under `/tmp/nt140-evaluation-datasets/{ctu,lumma}`. Fresh Zeek outputs are under `/tmp/nt140-evaluation-datasets/zeek-v1/`. Some large `conn.log` files are stored as lossless gzip with hashes in the extraction receipts computed on the original log bytes. The provider labeled conn logs can be read directly from `ctu/zeek.zip`.
- `generated/provenance/` has capture metadata, exact raw mount paths, Zeek logs' hashes and commands, field coverage and original labels. Zeek 9.0.1 ran from pinned image `zeek/zeek@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0`, with `--network none`, read-only PCAP mount, and `zeek -C -r /input.pcap 'LogAscii::use_json=T'`. Neither the acquisition nor analyzers contacted captured endpoints. Capture headers and PCAP statistics indicate coverage of the files actually released. An original capture BPF could not be confirmed for the external PCAPs.
- `generated/{ctu-p0,lumma-holdout,r2-v2}` contains normalized adapters, complete artifact manifests, reviewer input, frozen evaluator configs and receipts. `generated/r2-v2-replay` contains the native current-dev experimental replay. `generated/argus` contains the verified gzip and flow/tuple evidence.
- The local reproduction scripts `generated/extract_offline.py`, `generated/inventory_inputs.py`, `generated/prepare_populations.py`, `generated/finalize_indexes.py`, `generated/check_source_bindings.py` and `generated/argus/verify_argus.py` were used from the repo root. Run Python scripts importing repo modules with `PYTHONPATH=.`. Extraction receipts and normalized source bindings identify the exact existing extraction. A new Zeek extraction can issue new UIDs and log identities and should carry its own receipt.

Run `sha256sum -c SHA256SUMS` from this directory for the report files. Run `sha256sum -c reports/evaluation_datasets/quy/generated/local-output.sha256` from the NT140 root for the local response artifacts. Reviewer artifacts are kept in the existing ignored `generated/` convention. Restricted Section 5 archive links and checksum sidecars are distributed privately to designated reviewers. Use the [handoff](handoff_to_lam.md) for exact filenames, byte sizes, SHA-256 values and evaluator intake.
