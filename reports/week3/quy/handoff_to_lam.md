# Bàn giao Lâm sau review NT140 Week 3

> **Phạm vi phiên bản.** Các số liệu experimental trong tài liệu này thuộc checkpoint Week 3 `96fbf8a` (S01 100, S13 139 R2 hits). Chạy `--version experimental` trên nhánh `feature/dquy-r2-v2` dùng bản R2-v2 (83/57). Baseline giữ 69/45. [So sánh ba phiên bản và tái lập](r2_v2_notes.md)

Antigravity chấp nhận **ACCEPTED_WITH_LIMITATIONS** sau khi xác minh 191 tests cục bộ, 225 tests và 11 subtests trên snapshot tích hợp, 12/12 so sánh CSV theo byte, và 1.377/1.377 đối chiếu source row Argus S01. PR #12 của Lâm đã hợp nhất vào `dev` tại `6dd698c`. PR #13 của Thi đang mở, head `ff9bd9c`. [Final review](FINAL_REVIEW.md) · [PR #12](https://github.com/phuclam1908/NT140/pull/12) · [PR #13](https://github.com/phuclam1908/NT140/pull/13)

Các bảng `independent_audit/` giữ phát hiện từ lượt audit trước sửa. Dùng kết quả xác minh sau sửa và checklist để tra trạng thái bàn giao. [Audit lịch sử và đối chiếu hai finding](independent_audit/README.md) · [Final Review](FINAL_REVIEW.md) · [Review Resolution](review_resolution.md) · [Final Acceptance Checklist](final_acceptance_checklist.md)

Baseline của S01 và S13 giữ nguyên số hits R1/R2/R3 lần lượt 52/69/16 và 87/45/20. S04 là `NOT_APPLICABLE` cho HTTP. Experimental giữ thêm 31 hits R2 ở S01 và 94 ở S13 từ các capture dùng phát triển. Candidate labels và packet evidence cần adjudication độc lập trước khi dùng cho Precision, Recall, F1 hoặc FPR. [Báo cáo kỹ thuật](cross_scenario_detection.md) · [Xử lý review](review_resolution.md)

Khi dùng timing, lấy bản cục bộ `generated/review-resolution/baseline/beaconing_comparison.csv` có `http_host`. Hai dòng S13 `/g1.php` có CV 0,314962 và 1,185255. Giữ S04 HTTP rate và delta ở `NOT_APPLICABLE`.

S01 có 1.336 direct và 41 overlap-only transactions. So khớp giữa các đợt theo transaction ID nếu cùng extraction, hoặc directed 5-tuple và timestamp nếu khác extraction. `argus_row_number` tham chiếu file nguồn trong manifest. Với `lam_week2_review.py --source-root`, dùng source Week 2 tại `4c084785` theo `source_lock.json`. Registry EVD-048..055 được giữ nguyên sau merge cục bộ `4f80c3c2d92bf43160880b0d20f22b2fc2e01d4e` từ `origin/dev@6dd698c`. Suite sau merge đạt **226 tests và 11 subtests**. Replay cuối khớp 12/12 CSV với ba lượt lịch sử và xác minh 1.377/1.377 Argus source rows S01.

Các việc còn mở gồm đủ Argus và timezone S13, verdict cho transfer executable-like, benign HTTP/hold-out controls, điều phối ICMP PCAP S04, finding IDs và bằng chứng từ các thành viên. Giữ family S13 chưa xác nhận và dùng ma trận N/A hiện có. [Kiểm kê](dataset_inventory.md) · [Danh sách đầu việc tích hợp](independent_audit/integration_blockers.csv)
