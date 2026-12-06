# Bàn giao Week 3 cho Lâm và Antigravity

Nhánh review là `feature/dquy-week3`, base `89162e8de2ed307f486b883358b428f0d6fb6709`. Sau fetch, `origin/dev` là `6dd698c9d8ee9bdae64b709a8cb539dad93c40af` và đã chứa PR #12. Test tích hợp dùng một snapshot riêng của `origin/dev` với các file Week 3 được chép vào thư mục tạm. Worktree hiện tại không merge PR #12. Chưa commit, push hoặc tạo PR.

## Checklist

| Bước | Trạng thái | Kết quả |
|---|---|---|
| 1. Audit repo, PR, handoff và dataset | DONE | Đối chiếu 3 SHA-256 PCAP, xác định infected IP, UTC, nguồn Zeek. Đọc PR #12 từ commit nguồn của Lâm. |
| 2. Tái lập Week 2 | DONE | S01 1.377 transactions, 1.236 UIDs, 52/69/16 rule hits, 122 unique, 2 MZ matches và CV đúng. 6/7 CSV baseline khớp byte sau sửa. Alignment khác số dòng Argus theo file nguồn và ghi chú direct. |
| 3. Runner đa kịch bản | DONE | Hỗ trợ 3 scenario, override logs/origins/Argus/MZ, tách version, header rỗng và trạng thái lỗi. |
| 4. Cross-scenario baseline | DONE | S04 HTTP không áp dụng. S13 2.586 transactions, hits 87/45/20, 112 unique. |
| 5. Traffic analytics | DONE | Connection, DNS, HTTP, traffic theo hướng, distributions và IAT. Hai PNG tái lập từ CSV. |
| 6. Ground truth / evaluation readiness | PARTIAL | S01 có 1.336 direct và 41 overlap-only. S13 thiếu Argus đầy đủ. Malware-performance cần adjudication độc lập. |
| 7. Gap analysis | DONE | Đối chiếu CB2, parser bare token, AJAX, IRC/UDP, reverse tunnel, inbound, duplication và MIME. |
| 8. Experimental | DONE | T1071.001 tăng thêm 31 hits S01 và 94 S13. IRC/flood prototype là NOT_APPLICABLE đối với ma trận HTTP. |
| 9. Regression và integration tests | DONE | Antigravity xác minh 191 passed trên nhánh review và 225 passed, 11 subtests passed trên snapshot tích hợp. Năm tests Week 2 đều qua. |
| 10. Tài liệu và tái lập | DONE | Report tiếng Việt, schema, lệnh, nguồn và generated artifacts. |
| 11. Antigravity independent review | DONE | ACCEPTED_WITH_LIMITATIONS. Đối chiếu byte 12/12 CSV và provenance Argus 1.377/1.377 transactions. |

## Các điểm cần Lâm và Antigravity kiểm tra

1. Kiểm tra hashes, SHA của code trong manifest và chấp nhận các ID dựa trên dòng log khi cùng extraction. Đối chiếu code trên snapshot `origin/dev` trước khi mở PR.
2. Ghi S04 là **NOT_APPLICABLE** cho HTTP. Dùng EVD-026/027/028 làm evidence cho IRC/UDP theo registry của Lâm. Giữ đơn vị PCAP frame, TCP stream và Zeek record.
3. Kiểm tra 31 HTTP tcp/6667 S01 và 44 S13 đã có R1, vì vậy R2 thêm hits chồng lấp. Xác minh 50 `/ajax.php` là candidates trong cùng capture phát triển rule. Review negative controls và cả những groups vốn không được alert.
4. Kiểm tra direct/overlap riêng, Argus claimant duy nhất và ID nguồn. Khi nhận đủ Argus S13, xác minh StartTime bằng directed 5-tuple và capture clocks trước khi chạy label association. Xác lập TP/FP/TN/FN chỉ khi có verdict độc lập theo rule và đầy đủ mẫu số. Giữ S13 family ở mức chưa xác nhận.
5. Giữ hai MZ matches Week 2 theo ledger gắn UID. Xác minh độc lập S13 theo frame và response trước khi đưa vào MZ ledger cho extraction này. Rà soát sample MIME/url và các case chưa xác minh. Đối chiếu ID evidence với registry của PR #12.
6. Nếu mở rộng IRC/flood, chốt scope, đơn vị và ground truth riêng. IRC PRIVMSG đã quan sát là evidence ứng dụng cần diễn giải theo sự kiện. Không gộp với HTTP rule metrics.

## Artifacts và log

Antigravity xác minh 191 tests trên nhánh review và 225 tests, 11 subtests trên snapshot tích hợp. Log cục bộ của lượt xử lý review ở `generated/review-resolution/pytest.log` và `generated/review-resolution/pytest_origin_dev.log`. [Kiểm định độc lập](FINAL_REVIEW.md)

[Cross-scenario detection](cross_scenario_detection.md) · [Reproduction và CSV schemas](README.md) · [Data inventory](dataset_inventory.md) · [Gap cases](detection_gap_cases.csv)

Kết quả sau sửa được lưu cục bộ ở `generated/review-resolution/`. Kết quả `verified/` và `independent_replay/` giữ làm đối chiếu. `source_lock.json` của Lâm kiểm chứng source Week 2 ở commit `4c084785`; khi dùng `--source-root`, trỏ vào snapshot đó. Candidate `argus_row_number` trong full binetflow khác số dòng trong bản trích Week 2. [Xử lý từng finding](review_resolution.md) · [Bàn giao tích hợp](handoff_to_lam.md)
