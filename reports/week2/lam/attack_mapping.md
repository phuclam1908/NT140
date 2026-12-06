# S01 — ATT&CK mapping review, tuần 2

**Phụ trách:** Lâm (`plam`) · **Ngày đối chiếu:** 2026-12-05.

Bản này cập nhật lập luận của mapping tuần 1 theo evidence mới trên `dev@4c084785`. Trạng thái `candidate/inferred` là mức ánh xạ của analyst, không phải xác nhận độc hại chỉ từ tên protocol, MIME, port hoặc rule ID. Packet observations trong report thành viên chưa được lượt này kiểm tra lại từ raw PCAP.

| Technique | Findings / evidence | Điều có thể hỗ trợ | Quyết định và giới hạn |
|---|---|---|---|
| [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | FND-001: EVD-006/024; FND-004: EVD-011/049 | HTTP CB2 trả endpoint và chuỗi kết nối tiếp theo; finalcortex có dataset C2 associations | Candidate/inferred C2 mapping theo từng chain. FND-002 `/sn.php` tiếp tục provisional, không coi hex/UA là bằng chứng độc lập về C2 |
| [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | FND-001/002/003: EVD-021/024/025 | HTTP-over-6667/888/88 thể hiện protocol/port pairing bất thường | Quan sát pairing được hỗ trợ; việc gán tactic C2 đòi hỏi chứng minh mục đích của traffic. Không suy ra 65500 là T1571 chỉ vì số port cao |
| [T1090 — Proxy](https://attack.mitre.org/techniques/T1090/) | FND-001: EVD-007 | SOCKS5 CONNECT và chuỗi chuyển tiếp SMTP giữa streams 89/141 | Candidate mapping phù hợp với giả thuyết bot đóng vai relay. Chưa tự chọn sub-technique hoặc xác nhận toàn bộ kiến trúc C2 |
| [T1095 — Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) | FND-001: EVD-007 | MITRE liệt kê cả SOCKS trong các protocol có thể bị lạm dụng cho C2 | **Không tự loại T1095 khi nhận diện SOCKS5.** Sửa lập luận cũ "không phân giải được payload nên là raw TCP C2"; giữ candidate có điều kiện về vai trò C2. TCP handshake riêng lẻ chưa đủ |
| [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | FND-003: EVD-009/010/025/053 | External → bot HTTP response bodies có dấu hiệu executable-like | Content transfer được hỗ trợ qua hồ sơ; tool/malware interpretation cần ngữ cảnh. Không có execution evidence. Phân biệt với lateral tool transfer giữa các thiết bị |
| [T1036.008 — Masquerade File Type](https://attack.mitre.org/techniques/T1036/008/) | FND-003: EVD-025 | `/bd.jpg`, declared `image/jpeg` nhưng reported MZ prefix/body | Candidate theo MIME/content mismatch. Chưa chứng minh tên file trên đĩa hoặc chủ ý của tác nhân; không coi URL đuôi ảnh là đủ |

T1090 và T1095 mô tả hai khía cạnh khác nhau: vai trò trung gian của proxy và loại protocol phục vụ C2. Một quan sát SOCKS5 có thể liên quan cả hai giả thuyết; mapping cần giải thích phạm vi, không thay kỹ thuật chỉ theo tên protocol. Định nghĩa chính thức của [T1095](https://attack.mitre.org/techniques/T1095/) nêu rõ SOCKS; định nghĩa [T1090](https://attack.mitre.org/techniques/T1090/) mô tả proxy điều hướng/chuyển tiếp giao tiếp.

Không xác nhận T1041 exfiltration, T1059 execution, IRC C2 hoặc SMB scanning từ hồ sơ hiện tại. Outbound volume, query hex, handshake hoặc MZ prefix không tự chứng minh các hành vi này.

Nguồn forensic: [EVD-006..025](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/analysis/network-forensics/S01/packet_evidence.md), [behavior report của Thi](https://github.com/phuclam1908/NT140/blob/4c084785baf200cba5547b4e7e5e207cd8ad2ca2/reports/week1/thi/behavior_evidence.md). Các liên kết MITRE trong bảng được mở và đối chiếu ngày ghi trên báo cáo; không coi định nghĩa technique là bằng chứng về sự kiện S01.
