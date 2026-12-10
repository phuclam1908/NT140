# Behavioral-v1.1 — tiếp nhận và detection validation

Bản này giữ kết quả tiếp nhận ban đầu. [Đợt adjudication tiếp theo](../adjudication/README.md) bổ sung hai nhãn POSITIVE có căn cứ độc lập trong artifact cho cùng một flow S04, metrics/readiness mới và 443 reviewed-unresolved units. Các CSV ở bản tiếp nhận này giữ nguyên để tái lập lịch sử.

Lâm · 2026-12-10 · [PR #19](https://github.com/phuclam1908/NT140/pull/19) tại `8ee22a341b6ddf738afeff63f2e1214fec887187` · evaluator [PR #17](https://github.com/phuclam1908/NT140/pull/17) tại `27c354b23f7275a79de9f50491c7e1e6996e2643`.

Đã nhận và kiểm full extracted handoff. Bộ này cập nhật kết quả behavioral của Mục 5; snapshot HTTP, R2-v2 và các placeholder lúc import ban đầu vẫn được lưu ở thư mục cha. Capture và synthetic chạy bằng hai config riêng theo effective CIDR scope, cùng split development. Synthetic chỉ kiểm chứng logic và tái lập.

## Nguồn và provenance

- [Archive bàn giao](https://drive.google.com/file/d/1gZPYfn7YpWtpofj6rI-Vq_3zv2VzMPQR/edit): `NT140-Section4-Behavioral-v1.1-handoff.tar.zst`, kích thước source-reported 42.494.245 bytes; expected SHA-256 `d59f4852ca821f7177dde1b87591bfbe244d53fa4bbfe39595e8b49bc0b7602d`.
- Đầu vào kiểm thực tế là folder đã giải nén `section4-behavioral-v1.1/`. **234/234** nội dung trong `SHA256SUMS` khớp; **81/81** file overlap với Git snapshot trước commit sửa tài liệu khớp byte. File nén không có trong workspace nên compressed digest chưa được kiểm độc lập.
- Evaluator hiện tại có SHA-256 `aa5caeb6fafaa562b99e2bd8af8511edb399c064faa897528c112d87ea4b7f00`. Gói còn giữ evaluator cũ `b7b4a326` để tái lập lịch sử; lần kiểm này dùng bản đã sửa R2-v2/population guards tại `27c354b`.
- Capture ledger SHA-256 `2a5527a63486c61336250d5a1f6bb420da45f37ed360fa7774b3847f49427b40`; synthetic ledger `b05010032a3166868e0fa439726d8f1d27e6563ef179ac8326e915b513f8ac0c`.
- [Receipt](receipt.json) ghi kết quả/hash các snapshot nhỏ. Mỗi scope có input manifest khóa engine, config, cohorts, ledger, code/config contracts và normalized evidence sources. Raw PCAP hashes giữ ở mức source-reported.

## Unit và kết quả tiếp nhận

| Module | Rules | Directed evaluation unit |
|---|---|---|
| Beaconing | RULE-004 | Populated fixed UTC endpoint window 3.600 s |
| DNS Anomaly | RULE-005 | Populated fixed UTC endpoint/resolver window 3.600 s |
| Outbound Flow | RULE-006, RULE-007, RULE-008 | Populated fixed UTC connection-start endpoint window 60 s |

Endpoint key gồm originator IP, responder IP/port và transport; direction `scoped_originator_to_responder`. Outbound module có ba rule decisions trên mỗi window. S04 có behavioral units phù hợp; ba rule HTTP trên S04 vẫn NOT_APPLICABLE trong snapshot riêng.

| Scope | Scenario | Event/rule decisions | Evaluation cohorts | Truth | Performance |
|---|---|---:|---:|---|---|
| Capture | S01 | 59.201 | 5 | UNKNOWN | BLOCKED_BY_DATA |
| Capture | S04 | 103 | 5 | UNKNOWN | BLOCKED_BY_DATA |
| Capture | S13 | 37.666 | 5 | UNKNOWN | BLOCKED_BY_DATA |
| Synthetic | SYNTH | 58 | 5 | UNKNOWN | BLOCKED_BY_DATA |

Capture có 16 ALERT, 96.771 NO_ALERT và 183 UNKNOWN predictions; synthetic có 4 ALERT và 54 NO_ALERT. Mọi ground-truth label/verdict vẫn UNKNOWN, kể cả các decision đã có packet/evidence context. Cả 20 cohort đều development/in-sample; TP/FP/TN/FN, Precision/Recall/F1/FPR đều N/A, không có eligible confusion matrix.

| Snapshot | Metrics | Readiness | Input manifest |
|---|---|---|---|
| Capture: 15 cohorts | [evaluation_metrics.csv](capture/evaluation_metrics.csv) | [evaluation_readiness.csv](capture/evaluation_readiness.csv) | [evaluation_input_manifest.json](capture/evaluation_input_manifest.json) |
| Synthetic: 5 cohorts | [evaluation_metrics.csv](synthetic/evaluation_metrics.csv) | [evaluation_readiness.csv](synthetic/evaluation_readiness.csv) | [evaluation_input_manifest.json](synthetic/evaluation_input_manifest.json) |

## Kiểm chứng đã chạy

- Tất cả 97.028 source-record bindings qua evaluator: timestamp/unit/direction, typed features, canonical feature object, dataset/source hash và frozen rule lock.
- 36 current output hashes và 16/16 capture alert crosswalk: old/new alert IDs, event/unit ID, adapter hash/record cùng original evidence metadata khớp. Hai direct S04 associations và các window associations giữ mức xác minh như nguồn; chưa độc lập xác minh lại raw frames.
- V1/v1.1 giữ event/unit identity và alert status; beaconing/outbound features giữ nguyên. Existing DNS features thay đổi ở 1.315 S01, 1 S04 và 23 S13 windows; SYNTH 0. Đây là thay đổi feature population/coverage, không phải cải thiện Precision.
- Tạo lại 2 synthetic fixtures, chạy ba modules: 9/9 module files và 2/2 execution matrices byte-identical với gói; 26 focused behavioral tests pass.
- 98 relative links trong bộ tài liệu PR #19 hợp lệ; DNS comparison có trong archive đúng đường dẫn đã sửa.

## Tái lập evaluation

Giải nén gói đã nhận vào một root riêng và verify `SHA256SUMS` theo `HANDOFF.md`. Từ checkout chứa evaluator PR #17 hiện tại, đặt `handoff_root` tới folder đã giải nén:

```sh
repo_checkout="$PWD"
handoff_root=/path/to/section4-behavioral-v1.1
validation_out=$(mktemp -d)
for scope in capture synthetic; do
  python3 "$repo_checkout/scripts/lam_evaluation.py" \
    --repo-root "$handoff_root" \
    --config "$handoff_root/reports/section4/quy/results_v1_1/${scope}_pr17_config.json" \
    --cohorts "$handoff_root/evaluation/${scope}_cohorts.json" \
    --ledger "$handoff_root/evaluation/${scope}_ledger.csv" \
    --out "$validation_out/$scope"
done
```

Kết quả mong đợi: capture 15 và synthetic 5 cohort BLOCKED_BY_DATA; mọi metric N/A; 0 confusion matrices. Các source/contract hashes phải đúng trước khi tiếp nhận adjudication mới. Ground truth/population certification theo [protocol](../evaluation_protocol.md).

## Kết luận và đầu vào còn thiếu

**VALIDATED:** integrity, source/config/unit/feature bindings, crosswalk structure và synthetic implementation/reproduction của gói đã nhận.

**PARTIALLY_VALIDATED:** diễn giải packet/evidence và provenance S01; extraction lineage còn source-reported. Archive đầy đủ cho evaluator; sáu real Zeek conn/DNS logs cùng PCAPs là external inputs nên chưa chạy lại capture detector hoặc packet-catalog/physical-frame verification trong lượt này.

**BLOCKED_BY_DATA:** malicious/benign performance, false-positive/false-negative adjudication và independent generalization. Cần exact-unit independent truth gồm non-alert positives, certified population manifest, benign controls cùng feature visibility, hold-out và raw replay inputs. Full Argus S13/checksum/timezone và S04 ICMP PCAP vẫn chưa có. S13 malware family/fast-flux UNCONFIRMED; exfiltration UNVERIFIED. Không tuyên bố full scientific validation.
