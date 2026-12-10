# Section 4 output schema

The decision envelope uses schema `section4-v1`. The current default configuration is `behavioral-v1.1`, whose RULE-005 contract uses feature schema `section4-dns-v1.1`. The historical `behavioral-v1` profile uses `section4-v1` for all rule contracts.

## Unit, direction, time and identity

A `time_window` is a fixed, half-open UTC epoch bucket `[window_start, window_end)`. It is grouped by Zeek originator IP, responder IP, responder port and TCP/UDP transport. Hourly windows are used for beaconing and DNS, and minute windows for outbound flow. Stride equals window size. Only populated groups are exported. The observation scope follows the configured source CIDRs. Responder network membership is unrestricted. Originator means Zeek's connection orientation and can be uncertain for partial flows. The originator port is available in source records. The grouping intentionally spans changing source ports.

Timestamps have six fractional UTC digits and a trailing `Z`. Zeek `ts` is converted to integer microseconds with round-half-even before window assignment. Connection starts and DNS transaction-record timestamps select the bucket. A connection can end after its bucket. Whole-connection counters belong to the starting bucket without interpolation. Capture-relative seconds for evidence comparison use the first PCAP timestamp listed in the [report](behavioral_detection_report.md).

The hash function is SHA-256 of compact sorted-key JSON encoded as UTF-8. Identical input bytes, configuration and commands yield stable decision order, IDs and features.

| Field | Meaning |
|---|---|
| `schema_version`, `scenario`, `module`, `rule_id` | Schema, scenario, actual module ID and actual rule ID |
| `unit_id` | `U-` plus hash of schema version, scenario, module, input hash, directed tuple and UTC start/end in integer epoch microseconds |
| `event_id` | `E-` plus hash of unit ID and rule ID, suitable for one decision per rule and unit |
| `alert_id` | `A-` plus hash of event ID and rule lock for ALERT. JSON null for other decisions. |
| `detection_unit`, `direction` | `time_window` and `scoped_originator_to_responder` |
| `source`, `destination`, `destination_port`, `protocol` | Canonical IP literals, integer responder port and Zeek transport |
| `window_start`, `window_end` | Explicit UTC window bounds |
| `features`, `thresholds`, `reason` | Versioned feature object, effective configuration block and rationale text |
| `alert_status`, `rule_lock_id`, `verification_status` | ALERT, NO_ALERT or UNKNOWN, canonical parameter/source lock and UNVERIFIED independent assessment state |
| `evidence_reference` | Input path, exact input SHA-256, sorted physical source line numbers and separately listed exact duplicate lines |

Each module writes `units.jsonl`, PR #17-compatible `units.csv` and `rule_contracts.json`. Each JSONL row is a complete decision. The CSV uses `timestamp_utc` and `end_timestamp_utc` as window aliases and `feature_values` as canonical JSON. An empty CSV alert ID represents JSON null. Physical log line numbers start at 1. `csv_record:N` for Lâm's adapter starts at 2 after the CSV header. Exact duplicate rows are identified by decoded JSON object equality after canonical serialization within each group. Distinct rows with equal timestamps are retained. The top-level manifest records inputs and outputs with SHA-256, capture lineage when available, per-rule decision counts and dropped-record diagnostics.

## Feature definitions

**Shared.** `first_observation_utc` and `last_observation_utc` are the earliest and latest retained row timestamps. `exact_duplicate_rows` counts removed byte-semantically equivalent JSON records. The per-module manifest counts input rows, deduplicated rows, out-of-scope origins, unsupported transport, and outside-resolver-port records as applicable.

**Beaconing / RULE-004.** `connection_count` counts retained Zeek connection records. `observation_seconds` is last minus first start. `positive_intervals`, `duplicate_timestamps`, and `duplicate_timestamp_fraction` count strictly positive sorted adjacent gaps, extra starts at identical microseconds, and the latter divided by connection count. `min_positive_iat_seconds`, `max_positive_iat_seconds`, `iat_mean`, `iat_median` and `iat_std_population` are seconds over positive gaps. `iat_cv` is population SD divided by mean. The historical statistics helper rounds its four summaries to six decimals. `short_gap_fraction` is the fraction of positive gaps at or below `burst_gap_seconds`. `known_response_rows`, `missing_response_packet_rows` and `invalid_response_packet_rows` describe field coverage. `response_fraction` is the fraction of known rows with `resp_pkts > 0`. `connection_states` is a count by recorded state. `missing_uid_rows` counts absent UIDs and `reused_uid_count` counts distinct UIDs reused after exact deduplication. `timing_observation` is PERIODIC, BURST, IRREGULAR, INSUFFICIENT_OBSERVATIONS or UNCERTAIN_RETRANSMISSION. The last category asks for packet review. Small samples fail the rule minimum and remain present in the export.

**DNS anomaly / RULE-005.** `dns_log_records` counts retained Zeek transaction records. An explicit nonstandard opcode contributes only to `nonstandard_opcode_records`. A usable query name is trimmed, converted to lowercase and stripped of one terminal dot. `queryless_records` includes absent/invalid query names, `missing_query_field_records` counts absent/null names, and `queryless_with_rcode` counts queryless records with known response codes. `query_count` counts query-bearing records and `queries_per_minute` uses the full configured window denominator. `known_rcode_queries`, `unknown_rcode_queries` and `rcode_coverage` describe the response-code denominator. `nxdomain_count` and `nxdomain_rate` use known codes among query-bearing records only. `queries_with_reply_metadata` counts query records with a classified rcode, visible answers or RTT. `queries_without_reply_metadata` describes visibility. No-reply metadata can also reflect incomplete logging. `distinct_query_names` counts normalized full names and `distinct_name_fraction` divides this by query observations. `mean_name_length_chars` and `max_name_length_chars` use character counts. `mean_name_entropy_bits` and `max_name_entropy_bits` use query-weighted Shannon character entropy in bits per character. `distinct_names_with_long_high_entropy_label` counts unique full names containing a qualifying label and `long_high_entropy_name_fraction` divides it by distinct names. `answer_values` counts logged answer elements, `distinct_answer_ips` counts parsable IP addresses, and `ttl_values` and `median_ttl_seconds` describe valid observed TTLs. Missing and malformed answer/TTL arrays are counted separately. `queries_with_transaction_key` counts queries with UID and transaction ID and `repeated_transaction_key_observations` counts repeat occurrences of UID, transaction ID, qtype and name after exact deduplication. Zeek can collapse retries, and reuse can create repeated keys.

**Outbound flow / RULE-006–008.** `connection_count` counts Zeek connection rows. For `orig_bytes`, `resp_bytes`, `orig_ip_bytes`, `resp_ip_bytes`, `orig_pkts` and `resp_pkts`, the `_sum` fields use observed nonnegative integer values. Each has corresponding `_missing_rows` and `_invalid_rows` fields. Zeek-supplied directional payload bytes, IP-layer bytes and packets retain their separate units. Sums under partial visibility are observed lower bounds. `duration_sum_seconds`, `median_duration_seconds` and `max_duration_seconds` aggregate per-connection elapsed time. A sum may exceed the bucket width due to overlap and long-lived flows. `duration_missing_rows` and `duration_invalid_rows` track coverage. `outbound_payload_fraction` is orig/(orig+resp) when both sides are observed for every record and the total is positive. `threshold_transfer_count` counts connections meeting the originator payload threshold. `max_connection_mean_orig_packets_per_second` is the maximum finite observed `orig_pkts/duration` among positive-duration connections. It is a whole-connection estimate. RULE-007 separately checks its minimum sustained duration, minimum packet count and maximum responder-to-originator packet ratio. `flood_qualification_unknown_rows` counts potentially qualifying connections with unavailable fields, while `flood_review_lines` lists qualifying source records.

In behavioral-v1.1, RULE-005 counts normalized query observations in `query_count`. Only the sparse shadow in an isolated qualifying UDP pair is omitted from those statistics. Both line references remain in `evidence_reference.record_lines`. The `duplicate_like_pairs`, `ambiguous_duplicate_like_clusters`, and `incomplete_duplicate_identity_lines` lists record association details. [Normalization policy and comparison](review_resolution.md)

Missing numeric values and undefined denominators are JSON null. An observed numerical zero stays zero. Count features may sum to zero even when coverage is absent, so read the corresponding coverage fields.

## Execution states

| Status | Meaning |
|---|---|
| INPUT_MISSING | Required log absent |
| EXTRACTION_INCOMPLETE | Empty or malformed in-scope data, default extraction lineage conflict, or all decisions UNKNOWN |
| NOT_APPLICABLE | Valid input had no records in supported protocol and originator/resolver scope |
| SUCCESS_NO_ALERTS | At least one supported evaluation succeeded and all determinate decisions are NO_ALERT |
| SUCCESS_WITH_ALERTS | One or more ALERT decisions against the available metadata |
| EXECUTION_FAILED | Input read or detector processing failure, or source hash changed during evaluation |

The matrix uses null/blank alert totals for non-success states. SUCCESS can include UNKNOWN decisions. The CLI exits 1 for incomplete, missing or execution-failed cases and 0 for successful evaluation or unsupported scope. CLI/configuration errors exit through argparse. A syntactically malformed or structurally incomplete input produces no partial candidate totals.
