# Ground truth S01 / S04 / S13

Nhãn được dựng từ PCAP gốc (SHA-256 khớp manifest của nhánh `dev`, commit `c29d29a`).

**Trạng thái: nhãn do AI (Claude) gán, CHƯA có người duyệt.** Người gán nhãn đã xem tài liệu và output detector của `dev` trước khi viết luật, nên đây không phải review mù hay độc lập. S01/S13 cũng là dữ liệu phát triển rule, không phải hold-out.

## File

| File | Đơn vị | Nội dung |
|---|---|---|
| `flows_{S01,S04,S13}.csv.gz` | TCP/UDP stream | 15.617 / 172 / 78.653 flow, mỗi flow một nhãn |
| `http_{S01,S13}.csv` | HTTP request | 1.387 / 2.649 request, kèm truth cho T1571, T1071.001, T1105 |
| `dns_names_*.csv` | tên miền | dùng thay nhãn flow khi một UDP stream chứa nhiều tên |
| `rule_truth_http.csv` | transaction × rule | nối với alert matrix của `dev`, có TP/FP/FN/TN |
| `window_truth.csv` | cửa sổ × rule | RULE-006/007 (đủ 28 cửa sổ S04 mỗi rule), RULE-004/008 (chỉ alert) |
| `metrics.csv`, `summary.csv`, `checks.json` | | số liệu tổng hợp |

`flow_id` = `<scenario>-TCP<n>`, trong đó n là `tcp.stream` của tshark. Mở Wireshark và lọc `tcp.stream == n` để kiểm lại. `request_frame` là `frame.number`.

## Nhãn

- `MALICIOUS`: do malware tạo ra. `BENIGN`: nền hệ điều hành/mạng lab. `MIXED`: một flow chứa cả hai. `UNKNOWN`: chưa đủ bằng chứng.
- `confidence` HIGH: có payload giải mã được, phản hồi của server hoặc quan hệ nhân quả trực tiếp. MEDIUM: suy luận từ hành vi hoặc hạ tầng.
- Flow do host khác mở tới máy nhiễm là `UNKNOWN`, theo README của CTU.

## Định nghĩa dương tính của từng rule

| Rule | POSITIVE khi | Ghi chú |
|---|---|---|
| T1571 | C2 hoặc tải payload qua HTTP ở port ngoài 80/443/8080 | |
| T1071.001 | HTTP dùng để check-in, nhận lệnh, báo cáo | tải PE và trang quảng cáo là NEGATIVE |
| T1105 | response chứa PE không ký từ chuỗi loader, kể cả PE mã hóa XOR hoặc bị cắt giữa chừng | blob mã hóa lớn và PE có chữ ký là UNKNOWN |
| RULE-004 | mọi flow trong cửa sổ là C2 | click-fraud định kỳ để UNKNOWN, cần nhóm quyết định |
| RULE-006/007 | cửa sổ chứa UDP flood theo lệnh C2 | |
| RULE-008 | luôn UNKNOWN | dữ liệu SOCKS5 chuyển tiếp, chưa chứng minh là exfiltration |

## Bằng chứng chính

- **CB2, port 6667:** cả 75 URI `/?<hex>` giải được bằng XOR một byte (khóa = byte thứ 2 XOR `0x3d`), ra dạng `c=..&p=13500&u=173&v=3425&...&e=C:\WINDOWS\TEMP\7hyyhnwf.exe&g=init`. Đây là HTTP, không phải IRC.
- **Proxy và spam:** CB2 trả `212.117.171.138:65500`; server này gửi SOCKS5 CONNECT ngược qua bot. Ghép được 163/202 (S01) và 627/628 (S13) lệnh với kết nối ra trong 30 s. Dịch thời gian 10-60 phút thì chỉ trùng 4-14 và 13-44 lệnh. Ghép trong 3 s là HIGH, 3-30 s là MEDIUM.
- **PE mã hóa XOR `0xA8`:** S01 frame 2393, 2398 (`77.79.4.96:41422`), 2475, 2502 (`60.199.114.56:10298`). Giải ra PE hợp lệ. T1105 bỏ sót cả 4.
- **Click-fraud:** `p6.asp` (gửi MAC máy nhiễm) và `g1.php`/`r.php` (gửi GUID) giao danh sách trang, bot mở trang rồi báo cáo.
- **S04:** lệnh `.udpflood` ở frame 448, packet flood đầu tiên ở frame 449.

## Kết quả đánh giá (tạm thời)

| Rule | Phạm vi | TP | FP | FN | TN | UNKNOWN | Precision | Recall |
|---|---|---|---|---|---|---|---|---|
| T1571 | S01+S13 | 139 | 0 | 0 | 3823 | 1 | 1,00 | 1,00 |
| T1071.001 | S01+S13 | 114 | 0 | 1051 | 2797 | 1 | 1,00 | 0,098 |
| T1105 | S01+S13 | 34 | 0 | 4 | 3919 | 6 | 1,00 | 0,895 |
| RULE-006, RULE-007 | S04, mỗi rule | 1 | 0 | 0 | 27 | 0 | 1,00 | 1,00 |

Cách đọc:

- **Không dùng FPR ở đây làm tỷ lệ báo nhầm trên traffic sạch.** Chỉ 7/4.036 request HTTP là BENIGN; hầu hết TN là traffic độc hại thuộc kỹ thuật khác.
- 909/1.051 FN của T1071.001 là tác vụ click-fraud. Nếu nhóm không coi đó là C2, recall là 114/256 = 0,445. 75 FN khác là CB2.
- Cột alert của T1071.001 lấy từ matrix gốc, chưa tính bản `R2_V2`.
- T1571 đạt 1,00 một phần vì truth và rule dùng chung allowlist port.
- RULE-006/007 chỉ có một sự kiện dương tính.
- RULE-004/008 chỉ có alert, `dev` không có cửa sổ NO_ALERT, nên không tính được recall/FPR. RULE-005 chưa có truth.

## Cần người duyệt trước

1. Click-fraud có tính là T1071.001 và RULE-004 không?
2. `212.117.174.7:4506` (902 flow) và `184.173.217.40:443` (64.118 flow) đều không bắt tay được. Nhãn C2 ở đây là suy luận; nhóm thứ hai chiếm 82% flow của S13, nên cần tách riêng khi tính số liệu theo flow.
3. `down.360safe.com/inst.exe` (2 lần): file có chữ ký với digest khớp nhưng do trình tải của bot lấy về. Chưa kiểm chuỗi chứng thư.
4. `ajax.php`, `irc.zief.pl` và các kênh nhị phân chưa giải mã được nội dung.

CSV chưa theo schema đầu vào của `scripts/lam_evaluation.py` (thiếu `rule_lock_id`, `independent_verification`...). Chỉ nên chuyển sau khi có người duyệt.

## Chạy lại

Cần Python 3.11+, tshark, và một bản checkout của `dev`. Chạy từ gốc repo:

```
python ground_truth/build_ground_truth.py extract --pcap-dir <thư mục PCAP> --cache <thư mục tạm>
python ground_truth/build_ground_truth.py build --cache <thư mục tạm> --dev <checkout dev>
```

`extract` mất khoảng 75 s, `build` khoảng 15 s. Thư mục cache chứa payload thô, gồm cả thông tin đăng nhập SMTP: **không commit**. Các CSV ở đây không chứa nội dung mail hay thông tin đăng nhập.
