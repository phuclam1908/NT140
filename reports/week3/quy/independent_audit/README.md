# Audit độc lập ban đầu

Các CSV và manifest trong thư mục này ghi lại lượt audit trước khi sửa. Trạng thái trong các bảng phản ánh thời điểm audit. Kết quả xác minh sau sửa nằm trong [Final Review](../FINAL_REVIEW.md), [Review Resolution](../review_resolution.md) và [Final Acceptance Checklist](../final_acceptance_checklist.md).

| Bằng chứng lịch sử | Finding | Kết quả sau sửa đã xác minh |
|---|---|---|
| [baseline_comparison.csv](baseline_comparison.csv), `MISMATCH_FORMAT` | AUD-W3-004 | `burst_gap_s` ghi `60.0`. Sáu trong bảy CSV S01 khớp byte với Week 2. CSV alignment khác số dòng nguồn và ghi chú direct. Đối chiếu xác nhận 1.377/1.377 Argus source rows. |
| [regression_review.csv](regression_review.csv), `DEFECT_CONFIRMED` | AUD-W3-002 | Khóa nhóm timing HTTP có `http_host`. Hai nhóm S13 `/g1.php` có CV lần lượt 0,314962 và 1,185255 sau khi tách host. |

Trạng thái bàn giao Week 3 là `ACCEPTED_WITH_LIMITATIONS`. Các metric chưa đủ dữ liệu vẫn ở `N/A`.
