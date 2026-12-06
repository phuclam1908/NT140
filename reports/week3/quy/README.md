# Tái lập NT140 Week 3

Chạy từ repo root với các PCAP đã đối chiếu [kiểm kê](dataset_inventory.md). Giữ Zeek S01 của Week 1–2 để tái lập ledger theo UID. Với S04 và S13, lệnh extraction cần thư mục đích mới, Docker image Zeek 9.0.1 đã có sẵn, TShark và capinfos.

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
sha256sum data/raw/*/pcap/*.pcap
TZ=UTC capinfos -M data/raw/*/pcap/*.pcap
bash scripts/extract_week3_zeek.sh \
  data/raw/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap \
  data/processed/scenario-04-rbot/zeek
bash scripts/extract_week3_zeek.sh \
  data/raw/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap \
  data/processed/scenario-13-virut/zeek
G=$(mktemp -d reports/week3/quy/generated/replay.XXXXXX)
.venv/bin/python -m src.analysis.week3_detection --out "$G" --version baseline
.venv/bin/python -m src.analysis.week3_detection --out "$G" --version experimental
.venv/bin/python -m src.analysis.week3_traffic \
  --run "$G/baseline" --experimental-run "$G/experimental"
env -u PYTHONPATH .venv/bin/python -m pytest -q
git diff --check
```

Tái lập test cần pytest 9.2.0 và Scapy 2.8.0. Hai test forensics tạo PCAP tổng hợp cần môi trường cho phép Scapy đọc interface metadata qua netlink. Không cần thu live traffic. Chọn `--out` mới cho mỗi lần chạy để giữ kết quả cũ. Lượt sau sửa review được lưu trong `reports/week3/quy/generated/review-resolution/`. Các thư mục `verified/` và `independent_replay/` lưu kết quả lịch sử. Dữ liệu cấp transaction, log và hình ở thư mục generated bị Git ignore.

Dùng `--scenario S13 --zeek-dir <dir> --source-ip <IP> --argus <CSV> --argus-timezone <IANA-zone> --mz-ledger <CSV>` để chọn input riêng. Có thể lặp `--source-ip` để chọn nhiều originator. S01 tự dùng ledger Week 2 với log mặc định và tự tìm Argus khi có đúng một file `.binetflow*` trong `labeled-flows`. Khi chỉ định Argus riêng, dùng timezone đã kiểm chứng. Bỏ các tùy chọn cho input tùy chọn chưa có. Các CLI Week 2 giữ cách gọi cũ. Với lệnh standalone, dùng `--scenario`, `--zeek-dir`, `--outdir` và `--source-ip` cho ba detector và normalizer. Dùng cùng `--outdir` để aligner tìm matrix và label coverage đọc CSV alignment. Aligner nhận `--conn` hoặc `--zeek-dir` và yêu cầu `--argus-timezone` cho scenario ngoài S01. Label coverage chỉ đọc CSV đã align, có thể chỉ định `--input`. CLI R2 nhận `--experiment configs/week3_http_experimental.json`.

Các delta experimental là kết quả in-sample của S01/S13. Giữ detector ở trạng thái unvalidated cho đến khi có tập hold-out và đối chứng benign automated HTTP độc lập. Nhánh POST bất thường cần CV đo được, nên timestamp trùng không tự tạo bằng chứng irregularity.

CSV tổng hợp Week 3 dùng UTF-8/LF. CSV cấp transaction và detector giữ CRLF theo định dạng Week 2 để đối chiếu byte. `argus_row_number` chỉ có ý nghĩa trong file được hash trong manifest. Không dùng số dòng để join giữa full binetflow và bản trích Week 2.

## Output

| File | Đơn vị hoặc chức năng |
|---|---|
| `run_manifest.json` | Phiên bản, HEAD, lệnh, thông số, SHA-256 source/config/input và trạng thái từng scenario |
| `cross_scenario_<version>.csv` | Cohort và tổng rule hits, distinct alerted transactions, ledger matches |
| `cross_scenario_rule_matrix.csv` | Một dòng cho mỗi scenario/rule, alert coverage, direct/overlap hits, metric readiness |
| `<scenario>/http_transaction_alert_matrix.csv` | Mỗi dòng HTTP của origin được chọn, ID `<scenario>-HTTP-L<line>`, cờ rule và MZ |
| `<scenario>/http_alerts_long.csv` | Một dòng cho mỗi cặp transaction/rule |
| `<scenario>/http_argus_alignment_review.csv` | Một dòng mỗi transaction với flow association, nếu đã chạy alignment |
| `<scenario>/label_coverage_summary.csv` | Nhóm label gốc theo status, số transaction và số Argus row duy nhất trong nhóm |
| `alignment_summary.csv` | Tách transaction counts và connection UID counts cho direct/overlap |
| `traffic_comparison.csv`, `connection_distributions.csv`, `beaconing_comparison.csv` | Tổng traffic, distributions theo hướng và IAT theo đơn vị, với `http_host` trong khóa nhóm HTTP |
| `experimental/before_after.csv` | Thay đổi tập transaction ID theo rule và hợp các rule, kèm status mỗi phiên bản |

`SUCCESS_WITH_ALERTS` và `SUCCESS_NO_ALERTS` yêu cầu cohort HTTP có transaction và pipeline chạy xong. `NOT_APPLICABLE` có cohort rỗng sau khi xác minh. `INPUT_MISSING` thiếu input, `EXTRACTION_INCOMPLETE` có dấu hiệu bộ log chưa đủ hoặc không khớp, và `EXECUTION_FAILED` gặp lỗi đọc/parse/validate. S04 có CSV đủ header và 0 data rows. Số trống trong bảng tổng hợp biểu thị không có phép đo hoặc mẫu số. Giá trị `N/A` ở cột metric có lý do cho từng dòng. Chỉ sử dụng output của scenario có trạng thái thành công hoặc NOT_APPLICABLE đã xác minh.
