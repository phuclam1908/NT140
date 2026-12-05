# Ground truth từ README — S04 (CTU-13 Scenario 4 / Rbot)

| Mục | Giá trị |
|---|---|
| Nguồn | `datasets/scenario-04-rbot/pcap/README` (8 076 byte, SHA-256 `1826dd7913cffdab5d1907e784ec1af9040aec1dcc6f7f094ec3d32b5561eaf5`), README chính thức của Malware Capture Facility (CVUT) đi kèm PCAP |
| PCAP | `botnet-capture-20110815-rbot-dos.pcap` — README ghi: *"Capture with only the botnet traffic. It is made public."* |
| Capture CTU | CTU-Malware-Capture-Botnet-**45**. README **không** ghi số capture; số 45 và "Scenario 4" lấy theo bảng CTU-13, nhóm chốt ngày 2026-11-24 (prompt tuần 2 ghi nhầm Botnet-44/`20110812-rbot` = Scenario 3 — xem handoff) |
| Người ghi | Thương — Network Forensics · 2026-11-24 |

> Quy ước: trích dẫn nguyên văn đặt trong ngoặc kép, tiếng Anh. Giờ trong README là **CEST = UTC+2** (README viết `lun ago 15 … CEST 2011`); cột UTC do tôi quy đổi. Không chép địa chỉ email liên hệ trong README.

## 1. Máy nhiễm và cách gán nhãn

| Mục | README ghi | Ghi chú |
|---|---|---|
| Máy nhiễm | *"Windows XP Name: SARUMAN, IP: 147.32.84.165 (Label: Botnet)"* | Cùng máy ảo với S01 (MAC `08:00:27:b5:b7:19`, OUI VirtualBox — đo trong PCAP này) |
| Binary | *"Binary used: rbot.exe"*, MD5 `2467b3c8b259cecd6ce2d5c31009df10`, *"Probable Name: rbot"* | Hash chỉ là IOC; **không** tải/mở `rbot.exe.zip` |
| Nhãn flow | *"Put Botnet to the flows that come to or from the IP address 147.32.84.165"* | Nhãn theo IP, áp cho file netflow của **capture tổng** (`capture20110815.pcap`, không public). PCAP bot này chỉ chứa traffic của VM |
| Bot do nhóm CTU điều khiển | *"WARNING! We control this bot, because we recompiled the code."* | Kênh IRC và lệnh tấn công là do chính người làm thí nghiệm gửi (nick điều khiển `pepe…`) |

## 2. Timeline README → UTC

| CEST (README) | UTC | Sự kiện (README) |
|---|---|---|
| 15/08 10:59:23 | 08:59:23 | Bắt đầu capture tổng của khoa |
| 15/08 12:21:33 | 10:21:33 | *"We started the bot and the bot capture."* Mục tiêu DoS `147.32.96.69`, *"UDP packets to port 161"*, băng thông giới hạn *"40kBps"* |
| 15/08 13:06:40 | 11:06:40 | *"We stopped the dos capture, we stopped the malware."* — kết thúc file `botnet-capture-20110815-rbot-dos.pcap` |
| 15/08 13:25:40 → 13:46:43 | 11:25:40 → 11:46:43 | Thí nghiệm ICMP thứ 2, file **khác**: `botnet-capture-20110815-rbot-dos-icmp.pcap` (không có trong dataset này) |
| 15/08 13:47:00 → 14:06:29 | 11:47:00 → 12:06:29 | Thí nghiệm ICMP thứ 3 (300 kbps), file **khác**: `botnet-capture-20110815-rbot-dos-icmp-more-bandwith.pcap` |
| 15/08 15:11:46 | 13:11:46 | Dừng capture tổng |

**Mốc đo từ PCAP** (capinfos, UTC): packet đầu `2011-08-15T10:13:59.936948Z`, packet cuối `2011-08-15T11:20:10.945482Z`, 3 971.008534 s, 256 712 packet.

**Lệch giữa README và PCAP (UNCONFIRMED nguyên nhân).**
- PCAP bắt đầu **sớm 7 m 33.1 s** so với mốc 12:21:33 CEST và kết thúc **muộn 13 m 30.9 s** so với 13:06:40 CEST.
- Kết nối IRC đầu tiên ở `10:15:28.918915Z` (frame 18), tức cũng trước mốc 12:21:33 CEST.
- Bản log nội bộ của bot (gửi qua IRC, frame 256458–256527) ghi `13:15:28`, `13:32:37`, `13:50:58` cho đúng các sự kiện ở `10:15:28Z`, `10:32:37Z`, `10:50:58Z`. Như vậy **đồng hồ VM là UTC+3**, không phải CEST.
- Mốc README có lẽ ghi theo đồng hồ của người làm thí nghiệm. Báo cáo này dùng thời gian packet (UTC) làm chuẩn.

## 3. Hành vi README công bố cho file này

README liệt kê các dòng IRC sau (nick bot che sau 4 ký tự, mật khẩu `.login` không ghi):

| README | Ý nghĩa công bố |
|---|---|
| `NICK Pepe…`, `USER ghnn...[len=6] 0 0 :Pepe…` | Bot đăng ký với IRC server |
| `… PRIVMSG #zar...[len=9] :.login <mật khẩu>` → *"Password Accettata"* | Người điều khiển xác thực với bot |
| `.netinfo` → bot trả IP `147.32.84.165` | Thu thập thông tin |
| `.synflood 147.32.96.69 22 3600` (×2) → *"Done with flood (0KB/sec)"* | Lệnh SYN flood |
| `.tcpflood ack 147.32.96.69 22 3600` → *"Error sending packets … Packets sent: 0"* | Lệnh ACK flood — chính bot báo lỗi |
| `.udpflood 147.32.96.69 100000 1500 10 161` → *"Sending 100000 packets … Packet size: 1500, Delay: 10(ms)"* | Lệnh UDP flood tới port 161 |
| *"Attack was done, but we are not sure if it was successful because of the bandwith limit."* | Người làm thí nghiệm không chắc DoS thành công |

Mục "Analysis" cho hai thí nghiệm ICMP (`.ddos.syn`, `.icmpflood`, `.tcpflood syn`, `.ddos.random`) thuộc **hai file PCAP khác**. Không dùng các mục đó làm ground truth cho file này.

## 4. Giới hạn của ground truth

1. README không ghi SHA-256/MD5 của PCAP. File được người dùng tải từ một mirror (không phải link CTU gốc), nên tính toàn vẹn chỉ kiểm được gián tiếp: nội dung README khớp từng lệnh IRC tìm thấy trong packet (xem `packet_evidence.md` EVD-026..EVD-029). Hash của file đang dùng được ghi ở `datasets/dataset_manifest.csv`.
2. "Scenario 4 / Botnet-45" là theo bảng CTU-13 và quyết định của nhóm, không phải theo README.
3. README không nêu số packet kỳ vọng của flood. Lệnh ghi *"100000 packets"*, nhưng PCAP có 139 451 phân mảnh đầu tiên (xem `network_overview.md` §5). Nguyên nhân của chênh lệch này là UNCONFIRMED.
4. Nhãn "Botnet = mọi flow tới/từ 147.32.84.165" là nhãn theo IP. Theo nhãn đó, cả traffic nền của VM (NetBIOS, DNS của Java updater) cũng là "Botnet". Đây là lý do mọi kết luận ở đây đều dựa trên payload.
