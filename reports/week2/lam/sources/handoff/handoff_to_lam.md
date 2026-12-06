# NT140 - Traffic Analytics & Detection Handoff

**Phụ trách:** Quý
**Bàn giao cho:** Lâm
**Phạm vi:** Tuần 1-2, CTU-13 Scenario 1 (Neris)
**Máy nhiễm:** 147.32.84.165
**Repository:** phuclam1908/NT140
**Detection commit:** eb70b38 (merged into dev via PR #4)

## 1. Tuần 1 - Traffic Analytics

### Zeek Processing
- 31,735 Zeek connection records.
- 31,361 records do Neris khởi tạo.
- 1,377 HTTP records.
- Zeek logs: conn.log, http.log, dns.log, files.log.

### HTTP C2 - finalcortex.com
- Destination: 31.192.109.167:80.
- 54 HTTP transactions: 1 GET, 53 POST.
- POST URI: /snapbn/gate.php.
- Mean POST IAT: 146.752006 seconds.
- CV: 0.541497.
- Argus alignment: 53 direct, 1 overlap association.

### TCP SYN Analysis
- 1,930 Zeek conn records to 209.85.225.27:25.
- 1,804 Zeek conn records to 212.117.174.7:4506.
- conn_state S0, no observed successful TCP sessions.

Limitations:
- Zeek conn records are not independent TCP streams.
- Retransmissions and capture duplication affect counts.
- Forensics crosscheck requires clear counting units.
- Original FND IDs conflict with Thi/Lam finding IDs.

## 2. Tuần 2 - Beaconing Analysis

Endpoint 1:
- 60.190.223.75:888
- URI: /sn.php
- Requests: 8
- CV: 2.354637

Endpoint 2:
- 94.63.150.20:80
- URI: /sn.php
- Requests: 8
- CV: 1.196438

Conclusion:
Repeated HTTP requests with long hexadecimal parameters
were observed. Stable periodic beaconing is not confirmed.
The sample size per endpoint is small.

## 3. Detection Engineering

| Rule | HTTP transactions | Interpretation |
|---|---:|---|
| T1571 | 52 | HTTP on non-standard ports |
| T1071.001 | 69 | Suspicious repeated HTTP behavior |
| T1105 | 16 | Executable-response candidates |

- Total rule hits: 137.
- Unique alerted transactions: 122.
- Transactions without alerts: 1,255.
- 15 transactions triggered two rules.

### Zeek - Forensics Crosscheck
- Port 6667: 31 HTTP POST transactions.
- T1571 flagged all 31.
- T1071.001 flagged none.
- Port 88: 1 GET /bd.jpg.
- /bd.jpg triggered both T1571 and T1105.

Detection gap:
T1071.001 did not flag the distributed HTTP-over-6667
requests. This is not automatically 31 false negatives;
the detection target and label policy require review.

### Executable Transfer Evidence
- 16 HTTP executable candidates.
- All 16 matched Zeek files.log FUIDs.
- No missing bytes, overflow or timeout recorded.
- Two /p/out/kp.exe responses had packet-verified MZ.
- Response frames: 251 and 60954.
- TCP streams: 3 and 3265.
- Endpoint execution has not been demonstrated.

## 4. Ground Truth Alignment

- Total HTTP transactions: 1,377.
- Direct alignment: 1,336.
- Overlap associations: 41.
- Alerted direct: 121.
- Alerted overlap: 1.

Alerted transaction label families:
- CTU_C2: 92.
- CTU_BINARY_DOWNLOAD: 16.
- CTU_WEB: 8.
- CTU_OTHER: 6.

These are label associations, not approved TP/FP counts.

## 5. Testing & Reproducibility

- 5 unit tests passed.
- S01 detection pipeline reproduced successfully.
- Alert normalization and alignment reproduced.
- Label audit and coverage report regenerated.

## 6. Evaluation Limitations

- From-Botnet is not equivalent to confirmed C2
  for every HTTP transaction.
- Background is not assumed benign.
- HTTP-Ad and WEB are not verified normal negatives.
- Overlap associations are separate from direct matches.
- Scenario 1 was used during detector development.
- Independent benign evaluation remains pending.
- Precision, Recall, F1 and FPR are not finalized.

## 7. Lam Review Requests

1. Approve unique FND/EVD/IOC identifiers.
2. Finalize /sn.php finding status.
3. Approve direct/overlap alignment policy.
4. Define positive and negative samples per rule.
5. Review benign HTTP dataset availability.
6. Complete test matrix and metrics, or document N/A.
7. Integrate packet evidence and CTU-13 labels.
8. Record the T1071.001 HTTP-over-6667 detection gap.

## 8. Handoff Files

Source code and reports are in GitHub branch dev.

Local generated evidence includes:
- week2_reproduction.log
- sn_php_beaconing_summary.csv
- sn_php_iat_histogram.png
- sn_php_request_scatter.png
- nonstandard_http_port_alerts.csv
- web_behavior_alerts.csv
- executable_ingress_events.csv
- executable_ingress_candidates.csv
- http_transaction_alert_matrix.csv
- http_alerts_long.csv
- http_argus_alignment_review.csv
- http_argus_alignment_summary.json
- label_audit_for_lam.csv
- lam_alert_review.csv
- label_coverage_summary.csv
- nonstandard_http_6667_88_review.csv

Scope of Scenario 4 and Scenario 13 is Week 3.
