# S01 — Quyết định thống nhất Finding / Evidence ID

**Phụ trách:** Lâm (`plam`) · **Cập nhật:** 2026-12-06 · **Phạm vi:** hồ sơ tích hợp tuần 2.

Bảng này áp dụng cho tài liệu tuần 2 do Lâm tạo trong workspace. Nguồn đối chiếu là `dev` tại commit [`4c084785`](https://github.com/phuclam1908/NT140/tree/4c084785baf200cba5547b4e7e5e207cd8ad2ca2). Các file nguồn tuần 1 và gói bàn giao giữ nguyên; hồ sơ tích hợp đang được review trong [PR #12](https://github.com/phuclam1908/NT140/pull/12) vào `dev`.

## 1. Quy tắc giải quyết trùng mã

- Giữ FND-001/002/003 của Thi–Lâm vì chúng đã được dùng trong IOC, timeline và validation tuần 1.
- Đổi ba finding của Quý sang FND-004/005/006 trong hồ sơ tích hợp mới.
- Giữ EVD-001..004 của Thi và EVD-006..025 của Thương. Chuyển EVD-001..005 của Quý sang EVD-048..052.
- **EVD-005 không được cấp lại:** đây là mã cũ của Quý, hiện truy vết tới EVD-052. Dải EVD-026..047 đã thuộc catalog Thương trên dev mới; PR #12 đề xuất EVD-048..055 sau khi kiểm tra không trùng, để nhóm review và chốt trong PR.
- Tra cứu mã cũ bằng cặp `(source_namespace, legacy_id)`. Không tìm/replace một mã trần trên toàn repo.
- Thay mã không làm tăng mức độ tin cậy của finding. Trạng thái từ báo cáo thành viên và kiểm chứng độc lập trên raw data là hai trường riêng.

## 2. Finding chính thức trong hồ sơ tích hợp

| Mã | Nội dung | Mã cũ và cách tích hợp |
|---|---|---|
| FND-001 | CB2 discovery → endpoint handover → SOCKS5/SMTP relay | Giữ FND-001 Thi/Lâm; mở rộng bằng NF-01 và NF-07 của Thương |
| FND-002 | `/sn.php` lặp với tham số hex dài | Giữ FND-002 Thi/Lâm; periodic beaconing chưa xác nhận |
| FND-003 | HTTP executable-like content transfer | Giữ FND-003 Thi/Lâm; bổ sung response inventory và `/bd.jpg` |
| FND-004 | finalcortex GET + repeated POST | FND-001 Quý |
| FND-005 | SYN không phản hồi tới `209.85.225.27:25` | FND-002 Quý |
| FND-006 | SYN không phản hồi tới `212.117.174.7:4506` | FND-003 Quý |
| FND-007 | SMTP AUTH/DATA trên port 587 | NF-02 Thương; liên hệ FND-005 nhưng giữ tách phiên SMTP và failed SYN |
| FND-008 | DNS/MX trực tiếp tới DNS bên ngoài | NF-03 Thương |
| FND-009 | Kênh TCP nhị phân chưa rõ chức năng | NF-05 Thương; tiếp tục điều tra |
| NOTE-001 | HTTP bị gắn nhãn IRC/KRB5 và packet trùng capture | NF-04 Thương + EVD-023; ghi chú chất lượng dữ liệu |
| NOTE-002 | Google Update, WPAD, SMB browser có lời giải thích hợp lệ | NF-06 Thương; chưa phải tập Normal đã xác nhận |

Chi tiết trạng thái và giới hạn: [finding_registry.csv](finding_registry.csv). Bảng dịch mã đầy đủ: [finding_aliases.csv](finding_aliases.csv).

## 3. Evidence bị trùng giữa hai nguồn

| Mã trong nguồn Quý tuần 1 | Nội dung | Mã trong hồ sơ tích hợp |
|---|---|---|
| EVD-001 | 54 Zeek connections finalcortex | EVD-048 |
| EVD-002 | 54 HTTP records finalcortex | EVD-049 |
| EVD-003 | Thống kê IAT của 53 POST | EVD-050 |
| EVD-004 | 1.930 Zeek S0 records tới port 25 | EVD-051 |
| EVD-005 | 1.804 Zeek S0 records tới port 4506 | EVD-052 |

Ví dụ: `EVD-003` trong báo cáo Thi là HTTP `/sn.php` tại frame 4491; `EVD-003` trong finding của Quý là thống kê IAT finalcortex. Chỉ nghĩa thứ hai chuyển thành EVD-050.

| Mã bổ sung | Nguồn và phạm vi |
|---|---|
| EVD-053 | Manual MZ ledger của Quý: response frames 251/60954, streams 3/3265 |
| EVD-054 | HTTP alert matrix và Argus association CSV; có 1.377 transactions |
| EVD-055 | `/sn.php` event timestamps và CV; Lâm tính lại từ CSV |

Mọi EVD có owner, frame/stream nếu có, nguồn và tình trạng kiểm tra raw data trong [evidence_registry.csv](evidence_registry.csv). Bảng dịch mã: [evidence_aliases.csv](evidence_aliases.csv). `independent_raw_review=PENDING` nghĩa là lượt làm việc hiện tại chưa mở lại PCAP; không xóa kết quả packet review đã được thành viên ghi nhận trước đó.

## 4. Cách dùng khi cập nhật repo

1. Mỗi file được xác định namespace theo tác giả và phiên bản: `thi:week1`, `lam:week1`, `quy:week1` hoặc `thuong:s01`.
2. Đọc ngữ nghĩa trước khi dịch mã. Các tham chiếu EVD-006 trở lên đã được Thi thêm vào timeline là mã của Thương và giữ nguyên.
3. Cập nhật tiêu đề, bảng, IOC và timeline theo cùng bảng dịch khi thực hiện migration. Bản nguồn bất biến vẫn truy cập qua URL commit trong registry.
4. Soát mọi liên kết sau khi đổi mã; xem `ID-FND`, `ID-EVD`, `ALIAS-FND`, `ALIAS-EVD`, `ID-LINKS` trong [review_checks.csv](artifacts/review_checks.csv).

IOC-001..014 tiếp tục dùng các mã finding Thi/Lâm đã giữ. IOC mới bắt đầu từ IOC-015, có `confidence_scope` để phân biệt độ chắc chắn của quan sát với việc xác nhận độc hại.

Nguồn quyết định: [handoff của Thương](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/reports/week1/thuong/handoff.md), [finding gốc của Quý](https://github.com/phuclam1908/NT140/tree/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/evidence/findings), [validation tuần 1 của Lâm](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/reports/week1/lam/validation_report.md).

## 5. Đối chiếu catalog trên dev đã cập nhật

Catalog S01/S04/S13 được khóa tại [`89162e8`](https://github.com/phuclam1908/NT140/tree/89162e8de2ed307f486b883358b428f0d6fb6709). EVD-026..031 thuộc S04, EVD-032..040 thuộc S13, EVD-041..047 là evidence S01 bổ sung của Thương. Các mã này giữ nguyên.

Tám định nghĩa của Lâm từng dùng EVD-026..033 trong bản PR cũ chuyển lần lượt sang **EVD-048..055**; alias lịch sử phải tra namespace `lam:week2:pr12-d555c42`. Mã trần EVD-028 hiện có nghĩa của catalog S04; không dùng nó để tra thống kê finalcortex của Lâm.

Nguồn catalog bất biến nằm trong `sources/catalogs/`, kèm Git blob hashes và `integration_commit` trong source lock. Check `ID-CATALOG` xác nhận các allocation không trùng; regression test cũng đọc trực tiếp `analysis/network-forensics/S??/packet_evidence.md` của checkout khi có, để phát hiện collision với dev trong tương lai. Tham chiếu EVD-006..025 trong registry là dùng lại evidence S01 cùng nghĩa, không cấp định nghĩa mới.
