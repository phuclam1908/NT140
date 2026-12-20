# Ground truth S01 / S04 / S13

Nhãn được dựng từ PCAP gốc (SHA-256 khớp manifest của nhánh `dev`, commit `c29d29a`).

**Trạng thái: nhãn do AI (Claude) gán, CHƯA có người duyệt.** Người gán nhãn đã xem tài liệu và output detector của `dev` trước khi viết luật, nên đây không phải review mù hay độc lập. S01/S13 cũng là dữ liệu phát triển rule, không phải hold-out.

## File

| File | Đơn vị | Nội dung |
|---|---|---|
| `flows_{S01,S04,S13}.csv.gz` | TCP/UDP stream | 15.617 / 172 / 78.653 flow, mỗi flow một nhãn |
| `http_{S01,S13}.csv` | HTTP request | 1.387 / 2.648 request, kèm truth cho T1571, T1071.001, T1105 |
| `dns_names_*.csv` | tên miền | dùng thay nhãn flow khi một UDP stream chứa nhiều tên |
| `rule_truth_http.csv` | transaction × rule | nối với alert matrix của `dev`, có TP/FP/FN/TN |
| `window_truth.csv` | cửa sổ × rule | 56 cửa sổ S04 (RULE-006/007), 3 case S04 của RULE-004/005/008, mọi alert RULE-004/008, và mọi cửa sổ POSITIVE/UNKNOWN khác, kèm số đo |
| `window_population.csv` | cửa sổ × rule | đếm truth trên toàn bộ cửa sổ dựng từ PCAP, RULE-004 đến RULE-008 |
| `truth_candidates.csv.gz` | sự kiện × rule | 11.962 dòng, phủ đủ 499 case trong ledger gốc của `dev`, có đủ cột truth mà `scripts/lam_evaluation.py` yêu cầu, trạng thái chờ người duyệt |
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
| RULE-004 | nhịp mở kết nối đều, có phản hồi | đúng target đã đăng ký; không có nghĩa là C2 |
| RULE-005 | nhiều tên DNS dài/entropy cao và tỷ lệ NXDOMAIN cao | |
| RULE-006 | tổng payload chiều đi của cửa sổ ≥ 10 MiB | |
| RULE-007 | có kết nối ≥ 500 gói, ≥ 100 gói/s, gần như không có phản hồi | |
| RULE-008 | ≥ 3 lần gửi ≥ 64 KiB, tổng ≥ 1 MiB, ≥ 90% chiều đi | không có nghĩa là exfiltration |

RULE-004 đến RULE-008 được đo lại từ packet theo target và ngưỡng trong `config.json`. Precision của chúng vì vậy chỉ cho biết detector đo đúng hay không, không cho biết cảnh báo có độc hại hay không; cột `activity` ghi loại hoạt động. Giá trị cách ngưỡng dưới 10% (riêng tốc độ gói: 1%) để UNKNOWN. Tỷ lệ chiều đi của RULE-008 không áp biên này vì số byte đã khớp Zeek.

## Cách đo

- **Khử trùng:** PCAP S01/S13 ghi gói chiều đi của máy nhiễm hai lần, cách nhau vài micro giây. Bản thứ hai bị loại khỏi số đếm (cột `duplicate_packets` giữ số lượng). Payload TCP tính theo sequence number. Kiểm chứng: cửa sổ RULE-008 ở S13 ra 1.263.361 / 94.465 byte, khớp từng byte với Zeek.
- **Cửa sổ S04:** mỗi cửa sổ được neo vào packet có đúng mốc `first_observation_utc` (56/56, sai số ≤ 2 µs). Nhãn NEGATIVE có thêm cận trên: mọi gói IP cùng cặp nguồn-đích trên toàn capture vẫn dưới 500 gói và dưới 10 MiB.
- **RULE-004 và RULE-005:** SYN gửi lại với cùng sequence number không tính là lần mở kết nối mới. DNS chỉ gộp bản sao trong 1 ms; cửa sổ S04 ra 272 query, bằng số của Zeek.
- **Ghép HTTP:** so IP và port hai đầu, method, host và path trong khoảng ±1 giây. Chỉ nhận cặp có đúng một ứng viên ở cả hai chiều. Mỗi transaction ID và frame phải duy nhất trong capture. Với 1.315/1.377 transaction S01 và 2.370/2.586 transaction S13 ghép được, tổng cộng có 3.685/3.963 cặp. 278 transaction còn lại có nhiều ứng viên, được ghi `NOT_JOINED` và truth `UNKNOWN` cho cả ba rule. Danh sách event ID nằm trong `checks.json`. Request nằm trong bản tin lỗi ICMP được loại khi trích PCAP.

## Bằng chứng chính

- **CB2, port 6667:** cả 75 URI `/?<hex>` giải được bằng XOR một byte (khóa = byte thứ 2 XOR `0x3d`), ra dạng `c=..&p=13500&u=173&v=3425&...&e=C:\WINDOWS\TEMP\7hyyhnwf.exe&g=init`. Đây là HTTP, không phải IRC.
- **Proxy và spam:** CB2 trả `212.117.171.138:65500`; server này gửi SOCKS5 CONNECT ngược qua bot. Ghép được 163/202 (S01) và 627/628 (S13) lệnh với kết nối ra trong 30 s. Dịch thời gian 10-60 phút thì chỉ trùng 4-14 và 13-44 lệnh. Ghép trong 3 s là HIGH, 3-30 s là MEDIUM.
- **PE mã hóa XOR `0xA8`:** S01 frame 2393, 2398 (`77.79.4.96:41422`), 2475, 2502 (`60.199.114.56:10298`). Giải ra PE hợp lệ. T1105 bỏ sót cả 4.
- **Click-fraud:** `p6.asp` (gửi MAC máy nhiễm) và `g1.php`/`r.php` (gửi GUID) giao danh sách trang, bot mở trang rồi báo cáo.
- **S04:** lệnh `.udpflood` ở frame 448, packet flood đầu tiên ở frame 449.

## Độ phủ so với ledger gốc của `dev`

| | Case | POSITIVE | NEGATIVE | UNKNOWN |
|---|---|---|---|---|
| Ledger gốc | 499 | 2 | 0 | 497 |
| Hiện tại | 499 | 427 | 69 | 3 |

Cả 499 dòng ở đây là đề xuất của AI chờ người duyệt. Ba case UNKNOWN gồm 2 alert T1105 của `inst.exe` và alert RULE-004 ở S13 04h ngày 16/8 (độ phân tán nhịp 0,272, sát ngưỡng 0,3). Toàn bộ 11.962 dòng candidate gồm 1.358 POSITIVE, 9.764 NEGATIVE và 840 UNKNOWN. Trong đó, 834 UNKNOWN đến từ 278 transaction ngoài ledger gốc, mỗi transaction có ba rule.

## Kết quả đánh giá (tạm thời)

| Rule | Phạm vi | TP | FP | FN | TN | Truth UNKNOWN | Precision | Recall |
|---|---|---|---|---|---|---|---|---|
| T1571 | S01+S13 | 139 | 0 | 0 | 3546 | 278 | 1,00 | 0,3333 – 1,00 |
| T1071.001 | S01+S13 | 114 | 0 | 1052 | 2519 | 278 | 1,00 | 0,0789 – 0,0978 |
| T1105 | S01+S13 | 34 | 0 | 4 | 3642 | 283 (2 alert) | 0,9444 – 1,00 | 0,1066 – 0,90 |
| RULE-006 | S04, 28 cửa sổ | 1 | 0 | 0 | 21 | 0 | 1,00 | 1,00 |
| RULE-007 | S04, 28 cửa sổ | 1 | 0 | 0 | 27 | 0 | 1,00 | 1,00 |
| RULE-004 | S01+S13, chỉ 13 alert | 12 | 0 | - | - | 1 | 0,923 - 1,00 | N/A |
| RULE-008 | S13, chỉ 1 alert | 1 | 0 | - | - | 0 | 1,00 | N/A |

Cách đọc:

- **Prediction `UNKNOWN` là abstention, không phải TN.** RULE-006 có 6 cửa sổ như vậy: decision coverage 22/28 = 78,57%, và FPR chỉ là selective FPR trên 22 cửa sổ còn lại.
- **Khoảng precision/recall** là cận dưới và cận trên khi các truth UNKNOWN rơi vào trường hợp xấu nhất và tốt nhất. Không trích con số 1,00 của T1105 mà bỏ khoảng này.
- **Không dùng FPR ở đây làm tỷ lệ báo nhầm trên traffic sạch.** Chỉ 7/4.035 request HTTP là BENIGN; hầu hết TN là traffic độc hại thuộc kỹ thuật khác.
- 909/1.052 FN của T1071.001 là tác vụ click-fraud. Nếu nhóm loại click-fraud khỏi C2, recall trên phần đã ghép là 114/257 = 0,444. 75 FN khác là CB2.
- Cột alert của T1071.001 lấy từ matrix gốc, chưa tính bản `R2_V2`.
- Recall T1571 trên phần đã ghép đạt 1,00 một phần vì truth và rule dùng chung allowlist port.
- RULE-006/007 chỉ có một sự kiện dương tính, và là cùng một flow. Nhãn khớp hai quyết định POSITIVE của `thithikawaii` ở PR #22. Mình đếm 115.274 datagram, Zeek và PR #22 đếm 115.218; chênh 56 chưa rõ nguyên nhân, không ảnh hưởng nhãn.
- **Không thấy cửa sổ nào chắc chắn bị bỏ sót** khi dựng toàn bộ cửa sổ S01/S04/S13 cho RULE-004 đến RULE-008. Còn một cửa sổ RULE-004 chưa rõ và không có alert: S01 09h, `222.88.205.195:443` (nhịp đều nhưng tỷ lệ phản hồi 0,524 sát ngưỡng 0,5). Số cửa sổ dựng từ PCAP lệch với Zeek (ví dụ S13 outbound 10.582 so với 11.475) do hai công cụ tách kết nối khác nhau, nên chưa đủ để tính recall chính thức.
- RULE-005 không có cửa sổ dương tính nào, nên không tính được precision hay recall.

### Số cửa sổ dựng lại từ PCAP và số unit Zeek công bố

Mỗi ô ghi PCAP / Zeek, tính riêng theo rule. Đối chiếu theo từng event với toàn bộ `units.csv` là bước còn thiếu để tính recall RULE-004/008. Với S04 RULE-006/007, mỗi rule chấm trên 28 cửa sổ Zeek đã neo vào packet.

| Scenario | RULE-004 | RULE-005 | Mỗi rule 006/007/008 |
|---|---:|---:|---:|
| S01 | 6.240 / 6.238 | 2.932 / 2.935 | 14.690 / 16.676 |
| S04 | 25 / 18 | 1 / 1 | 35 / 28 |
| S13 | 3.233 / 3.217 | 25 / 24 | 10.582 / 11.475 |

## Cần người duyệt trước

1. Click-fraud có tính là T1071.001 không?
2. `212.117.174.7:4506` (902 flow) và `184.173.217.40:443` (64.118 flow) đều không bắt tay được. Nhãn C2 ở đây là suy luận; nhóm thứ hai chiếm 82% flow của S13, nên cần tách riêng khi tính số liệu theo flow.
3. `down.360safe.com/inst.exe` (2 alert T1105): file ký bằng chứng thư của 360.cn, digest khớp, nhưng do trình tải của bot lấy về. Nhiều khả năng là phần mềm thật bị cài để ăn hoa hồng. Chưa kiểm chuỗi chứng thư.
4. `ajax.php` (gồm 3 response mã hóa lớn chưa rõ có phải payload), `irc.zief.pl` và các kênh nhị phân chưa giải mã được nội dung.

`truth_candidates.csv.gz` ghi `independent_verification=AI_CANDIDATE_PENDING_HUMAN_REVIEW`, nên evaluator của nhóm sẽ từ chối dùng làm truth. Đây là chủ ý: chỉ người review mới đổi được trạng thái này. Cột `human_review` chỉ để đối chiếu.

## Chạy lại

Cần Python 3.11+, tshark, và một bản checkout của `dev`. Chạy từ gốc repo:

```
python ground_truth/build_ground_truth.py extract --pcap-dir <thư mục PCAP> --cache <thư mục tạm>
python ground_truth/build_ground_truth.py build --cache <thư mục tạm> --dev <checkout dev>
```

`extract` mất khoảng 20-75 s, `build` khoảng 20 s. Test: `python -m pytest tests/test_ground_truth.py`. Thư mục cache chứa payload thô, gồm cả thông tin đăng nhập SMTP: **không commit**. Các CSV ở đây không chứa nội dung mail hay thông tin đăng nhập.
