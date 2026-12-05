# Packet Evidence — S04 (CTU-13 Scenario 4 / Rbot, capture Botnet-45)

| Mục | Giá trị |
|---|---|
| PCAP | `botnet-capture-20110815-rbot-dos.pcap` |
| SHA-256 | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` (tính lại 2026-11-24, khớp manifest + config) |
| Công cụ | TShark/Wireshark 4.6.9; Zeek 9.0.1 (`zeek/zeek:lts`); tái lập: [`REPRODUCE.md`](REPRODUCE.md) |
| Người phụ trách | Thương — Network Forensics |
| Thời gian | UTC ISO 8601 + relative (giây từ frame 1 = `2011-08-15T10:13:59.936948Z`). Wireshark: View → Time Display Format → UTC Date and Time of Day |
| Biến | `T=tshark`, `P=datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap` |

**Quy ước.**
- Mức nhận định: OBSERVED / INFERRED / UNCONFIRMED.
- Confidence: Cao / Trung bình / Thấp.
- Trạng thái: Under investigation / Provisional. Chỉ Lâm chuyển sang Validated.
- EVD tiếp nối tuần 1 (EVD-006..025): S04 dùng **EVD-026..031**, S13 dùng EVD-032..040.
- Finding mới đặt tên tạm **NF-08..**, chờ Lâm cấp số FND.

**Che dữ liệu.**
- Tham số `.login` (mật khẩu bot) **không ghi**.
- Nick, ident và tên kênh IRC che sau 4 ký tự, giữ độ dài (`#zar...[len=9]`, `pepe...[len=6]`). Phần host của hostmask (`cmpgw-27.felk.cvut.cz`, máy của nhóm CTU theo README) giữ nguyên để đối chiếu.
- Không export object, không ghi payload ra đĩa.

## Bảng tóm tắt

| EVD | Finding | Frame chính | Stream | ts UTC | Src → Dst | Proto | Observation | Mức | Conf. | Trạng thái |
|---|---|---|---|---|---|---|---|---|---|---|
| EVD-026 | NF-08 | 19, 34, 253, 261 | tcp 1 | 10:15:28.957871Z | .165:1037 → 86.65.39.15:6667 | IRC (payload) | NICK/USER → `001 Welcome` → JOIN `#zar...[len=9]` | OBSERVED | Cao | Provisional |
| EVD-027 | NF-08 | 280, 290, 294, 354, 361, 371, 448 | tcp 1 | 10:19:21.640816Z | 86.65.39.15:6667 → .165 | IRC | người điều khiển `pepe...[len=6]` JOIN, `.login`, `.netinfo`, `.synflood`×2, `.tcpflood ack`, `.udpflood` | OBSERVED | Cao | Provisional |
| EVD-028 | NF-09 | 448 → 449 → 464; 256169; 256476 | tcp 1; udp 8 | 10:32:37.250252Z | .165:1043 → 147.32.96.69:161 | UDP (phân mảnh) | flood bắt đầu **1.666 ms** sau lệnh; 255 277 packet IP; 0 phản hồi | OBSERVED | Cao | Provisional |
| EVD-029 | NF-09 | 354–375; 256494, 256503 | tcp 1, 82 | 10:27:59.558527Z | .165 → 147.32.96.69 | IRC / TCP | `.synflood` và `.tcpflood ack` không tạo packet TCP nào; bot báo `Send error <10004>` | OBSERVED | Cao | Provisional |
| EVD-030 | NF-10 | 36163, 72153, 107926–107927; 256187 | tcp 1 → 82 | 10:40:17.570258Z | 86.65.39.15 → .165; .165 → 82.96.64.4 | IRC, DNS | Ping timeout lúc đang flood; 250 query DNS / 60 response; reconnect 10:51:32 | OBSERVED + INFERRED | Trung bình | Under investigation |
| EVD-031 | NF-11 | 37–192; 256205–256372 | tcp 3 … 152 | 10:15:29.155630Z | 85.190.0.3 → .165 | TCP | 138 stream REJ tới 28 port proxy, 2 đợt trùng thời điểm vào IRC | OBSERVED + INFERRED | Trung bình | Under investigation |

---

## EVD-026 — Bot đăng ký IRC thật (NICK, USER, 001, JOIN)

**Bằng chứng TShark đã che:** [ảnh EVD-026](../../../evidence/thuong/EVD-026_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-026_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-08 — IRC C2 của Rbot (đề xuất FND mới) |
| Frame(s) | **19** (NICK + USER; frame 20 là bản sao capture), **34** (`:pratchett.freenode.net 001 Pepe… :Welcome …`), **253** (`JOIN #zar...[len=9]`), **261** (`:Pepe…!~ghn...[len=7]@mas15.felk.cvut.cz JOIN :#zar...[len=9]`) |
| Stream | `tcp.stream 1` (147.32.84.165:1037 ↔ 86.65.39.15:6667) |
| Thời gian | 19: `2011-08-15T10:15:28.957871Z` / 89.020923 · 34: `10:15:29.144062Z` / 89.207114 · 261: `10:15:32.818171Z` / 92.881223 |
| Protocol | IRC (payload; Wireshark gắn nhãn IRC đúng; Zeek `service=irc`, `irc.log` 12 dòng) |
| Display filter | `tcp.stream eq 1 && irc` |
| Lệnh tái lập | `$T -r $P -n -Y "frame.number in {19, 34, 253, 261}" -T fields -e frame.number -e frame.time_epoch -e tcp.stream -e irc.request -e irc.response` |

**Observation.**
- Frame 19 chứa `NICK Pepe…[len=10]` và `USER ghnn...[len=6] 0 0 :Pepe…`.
- Server trả loạt numeric 001/005/372 (MOTD).
- Bot gửi `USERHOST`, `MODE … -x`, `JOIN #zar...[len=9]`. Server xác nhận JOIN ở frame 261.
- Đủ 5 loại lệnh IRC mà prompt yêu cầu: NICK/USER/JOIN/PRIVMSG/PING. Có 17 cặp PING/PONG sau khi khử 76 segment bị capture 2 lần.

**Interpretation.** Đây là IRC thật về cú pháp lẫn ngữ nghĩa, không phải nhãn theo port. Khác với S01 và S13, ở đó port 6667 chở HTTP.

**Lành tính / giới hạn.** freenode là mạng IRC công cộng. Bằng chứng là C2 nằm ở EVD-027 (lệnh tấn công), không phải ở việc dùng IRC.

**Ảnh cần chụp:** `evidence/thuong/EVD-026_irc_register_join.png` — Follow TCP Stream của stream 1, phần NICK → 001 → JOIN.

## EVD-027 — Người điều khiển ra lệnh qua PRIVMSG kênh `#zar...[len=9]`

**Bằng chứng TShark đã che:** [ảnh EVD-027](../../../evidence/thuong/EVD-027_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-027_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-08 |
| Frame(s) | 280 (`:pepe...[len=6]!~kvi...[len=6]@cmpgw-27.felk.cvut.cz JOIN :#zar...[len=9]`), 290 (`.login <che>`) → 291 (*"Password Accettata"*), 294 (`.netinfo`) → 295, 354 / 361 (`.synflood 147.32.96.69 22 3600`), 371 (`.tcpflood ack 147.32.96.69 22 3600`), **448** (`.udpflood 147.32.96.69 100000 1500 10 161`) |
| Stream | `tcp.stream 1` |
| Thời gian | 280: `10:19:21.640816Z` / 321.703868 · 290: `10:20:50.862784Z` / 410.925836 · 448: `10:32:37.250252Z` / 1117.313304 |
| Protocol | IRC |
| Display filter | `tcp.stream eq 1 && tcp.srcport==6667 && tcp.payload matches "PRIVMSG #[^ ]+ :[.]"` |
| Lệnh tái lập | `$T -r $P -n -Y "tcp.srcport==6667 && tcp.len>0" -T fields -e frame.number -e frame.time_epoch -e tcp.payload` rồi tách dòng `\r\n` (xem REPRODUCE §5) |

**Observation.**
- Có 10 dòng lệnh bắt đầu bằng `.`, tất cả từ cùng hostmask: 6 lệnh trong stream 1 và 4 lệnh sau khi kết nối lại (stream 82).
- Bot trả lời từng lệnh bằng PRIVMSG trong vòng 1 s: frame 291, 295, 355/358, 362/365, 372/375, 464.
- Danh sách lệnh trùng nguyên văn với mục "Traffic Analysis" của README.

**Interpretation.** Kênh IRC là C2 thật (≥ 2 đặc trưng: lệnh có cú pháp điều khiển + bot phản hồi/thực thi). README xác nhận bot do nhóm CTU điều khiển.

**Ảnh cần chụp:** `evidence/thuong/EVD-027_irc_operator_commands.png` — lọc `tcp.stream eq 1 && irc.response contains ".udpflood"` hoặc Follow Stream, đoạn frame 280–464.

## EVD-028 — UDP flood bắt đầu 1.666 ms sau lệnh `.udpflood`

**Bằng chứng TShark đã che:** [ảnh EVD-028](../../../evidence/thuong/EVD-028_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-028_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-09 — DoS UDP theo lệnh C2 |
| Frame(s) | **448** (lệnh) → **449** (phân mảnh đầu tiên tới 147.32.96.69) → **464** (bot: *"Sending 100000 packets to: 147.32.96.69 …"*) · packet flood cuối **256169** · log của bot **256476** (*"[08-15-2011 13:50:58] [UDP]: Finished sending packets to 147.32.96.69."*) |
| Stream | IRC `tcp.stream 1`; flood `udp.stream 8` (147.32.84.165:1043 → 147.32.96.69:161, datagram đã ráp; frame ráp đầu tiên 451) |
| Thời gian | 448: `10:32:37.250252Z` / 1117.313304 · 449: `10:32:37.251918Z` / 1117.314970 · Δ = **0.001666 s** · 256169: `10:51:32.188977Z` / 2252.252029 |
| Src → Dst | 147.32.84.165:1043 → 147.32.96.69:161 |
| Protocol | UDP qua IP phân mảnh (payload không phải SNMP: `snmp` → 0) |
| Display filter | `ip.dst==147.32.96.69 && ip.proto==17 && !icmp` (255 277 packet) · datagram ráp: `ip.dst==147.32.96.69 && udp.dstport==161` (115 274) |
| Lệnh tái lập | `$T -r $P -n -Y "frame.number in {448, 449, 464, 256169}" -T fields -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e ip.flags.mf -e ip.frag_offset` · `$T -r $P -q -z io,stat,60,"ip.dst==147.32.96.69"` |

**Observation.**
- 255 277 packet IP: 139 451 phân mảnh đầu và 115 826 phân mảnh sau.
- Đỉnh 252 packet/s (10:32:38); khoảng 13 700–14 500 packet/phút trong suốt 10:33–10:50.
- 147.32.96.69 **không gửi packet nào**.
- Zeek ghi 1 conn UDP `orig_pkts=115218`, `service=-`, history `D`, và 1 `weird` `fragment_overlap`.

**Interpretation.** DoS theo lệnh C2: lệnh → packet đầu cách nhau 1.666 ms, cùng đích và cùng port với lệnh, và bot tự xác nhận. Đây là ≥ 3 đặc trưng độc lập, nên dùng được từ "DoS".

**Giới hạn.**
- Lệnh ghi 100 000 packet; số phân mảnh đầu là 139 451. Chưa giải thích được (UNCONFIRMED).
- Tác động lên đích không đo được.

**Ảnh cần chụp:** `evidence/thuong/EVD-028_udpflood_command_to_first_packet.png` — lọc `frame.number >= 446 && frame.number <= 466`. Thêm `EVD-028_udpflood_iograph.png` — Statistics → I/O Graph với filter flood, khoảng 10:30–10:53.

## EVD-029 — SYN flood và ACK flood được lệnh nhưng không phát ra packet

**Bằng chứng TShark đã che:** [ảnh EVD-029](../../../evidence/thuong/EVD-029_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-029_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-09 (giới hạn của hành vi DoS) |
| Frame(s) | 354 → 355 (*"[SYN]: Done with flood (0KB/sec)"*) / 358; 361 → 362 / 365; 371 → 372 (*"[TCP]: Error sending packets to IP: 147.32.96.69. Packets sent: 0."*); log sau kết nối lại: 256494, 256503 (*"[SYN]: Send error: <10004>"*) |
| Stream | tcp 1 (lệnh), tcp 82 (log) |
| Thời gian | 354: `10:27:59.558527Z` · 371: `10:29:46.279397Z` · 256494: `10:52:58.799421Z` |
| Display filter | `ip.dst==147.32.96.69 && tcp` → **0 packet**; `ip.dst==147.32.96.69 && frame.time_epoch < 1313404357.25` → **0 packet** |
| Lệnh tái lập | `$T -r $P -n -Y "ip.dst==147.32.96.69 && tcp" \| wc -l` |

**Observation.**
- Không có packet nào tới 147.32.96.69 trước 10:32:37.251918Z (frame 449).
- Không có packet TCP nào tới đích trong cả capture.

**Interpretation.**
- OBSERVED: hai lệnh flood TCP thất bại.
- Lỗi Winsock 10004 là cuộc gọi bị gián đoạn; tên lỗi chỉ là tham khảo, không kiểm được.
- **Ý nghĩa cho nhãn:** nếu chỉ đọc README, có thể nghĩ đã có SYN/ACK flood. Packet cho thấy chỉ có UDP flood.

**Ảnh cần chụp:** `evidence/thuong/EVD-029_synflood_no_packets.png` — kết quả lọc `ip.dst==147.32.96.69 && tcp` (0 packet) cạnh frame 355.

## EVD-030 — Flood làm mất chính kênh C2 rồi bot kết nối lại

**Bằng chứng TShark đã che:** [ảnh EVD-030](../../../evidence/thuong/EVD-030_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-030_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-10 |
| Frame(s) | 36163, 72153 (bot PONG 10:35:05, 10:37:41) · **107926** (`:Pepe…!~g***@mas15.felk.cvut.cz QUIT :Ping timeout: 276 seconds`) · **107927** (`ERROR :Closing Link`) · DNS `irc.freenode.net` 10:40–10:51 · **256187** (NICK mới tới 82.96.64.4) |
| Stream | tcp 1 → tcp 82; DNS `udp.stream` .165:1025 ↔ 147.32.80.9:53 |
| Thời gian | 107926: `10:40:17.570258Z` / 1577.633310 · 256187: `10:51:32.281023Z` / 2252.344075 |
| Display filter | `tcp.stream eq 1 && irc.response contains "Ping timeout"`; `dns.qry.name=="irc.freenode.net"` |
| Lệnh tái lập | `$T -r $P -n -Y "dns.flags.response==0 && !icmp && frame.time_epoch>=1313404357.25 && frame.time_epoch<=1313405458.99" \| wc -l` (250) và tương tự với `response==1` (60) |

**Observation.**
- Trong cửa sổ flood (10:32:37–10:50:59) có 250 query DNS nhưng chỉ 60 response.
- Trước flood: 2 query, 1 response. Sau flood: 21 query, 3 response.
- Không có SYN mới tới port 6667 từ 10:40:17 tới 10:51:32.
- Lưu lượng flood đo được ≈ 197 kB/s, so với giới hạn *"40kBps"* trong README.

**Interpretation (INFERRED).**
- Bộ giới hạn băng thông, đặt sau điểm capture, làm rơi cả PONG lẫn DNS của bot.
- Thứ tự thời gian khớp, nhưng không có capture phía sau bộ giới hạn để kiểm.

**Ảnh cần chụp:** `evidence/thuong/EVD-030_ping_timeout_reconnect.png` — frame 107926 và 256187 (lọc `irc`).

## EVD-031 — 85.190.0.3 dò port proxy đúng lúc bot vào IRC

**Bằng chứng TShark đã che:** [ảnh EVD-031](../../../evidence/thuong/EVD-031_tshark.png) · [bản chữ](../../../evidence/thuong/EVD-031_tshark.txt). Đây là bản trích từ PCAP, chưa thay thế ảnh GUI Wireshark yêu cầu trong review.

| Trường | Giá trị |
|---|---|
| Finding | NF-11 (nền / ngữ cảnh, **không** phải hành vi bot) |
| Frame(s) | đợt 1: frame **37** → 192 (207 packet); đợt 2: frame **256205** → 256372 (207 packet) |
| Stream | tcp 3 … tcp 152 (138 stream, tất cả REJ) |
| Thời gian | đợt 1: `10:15:29.155630Z` / 89.218682 → `10:15:29.162041Z` (bắt đầu 0.237 s sau SYN tới IRC lúc 10:15:28.918915) · đợt 2: `10:51:32.404581Z` → `10:51:32.416717Z` / 2252.479769 (bắt đầu 0.138 s sau SYN kết nối lại lúc 10:51:32.266522) |
| Src → Dst | 85.190.0.3 → 147.32.84.165: 28 port (8080×16, 80×14, 3128×14, 8000×12, 1080×8, 443×6, 6588×6, 9090×6 …) |
| Display filter | `ip.src==85.190.0.3` |
| Lệnh tái lập | `$T -r $P -n -Y "ip.src==85.190.0.3" -T fields -e frame.number -e frame.time_epoch -e tcp.dstport \| sort -k3 \| uniq -c -f2` |

**Interpretation (INFERRED).**
- Hai đặc trưng độc lập: danh sách port toàn là port proxy, và thời điểm trùng từng lần bot kết nối IRC.
- Đây khớp với hệ thống dò open-proxy của mạng IRC, không phải bot quét.
- Detector "port scan" theo nguồn không được tính đây là hành vi của máy nhiễm vì chiều là **vào**.

**Ảnh cần chụp:** `evidence/thuong/EVD-031_proxy_probe_85.190.0.3.png` — Statistics → Conversations → TCP, lọc `ip.addr==85.190.0.3`.

---

## Đề xuất finding mới (chờ Lâm cấp số)

| Tạm | Nội dung | EVD | Mức |
|---|---|---|---|
| NF-08 | IRC C2 Rbot trên freenode, kênh `#zar...[len=9]`, có xác thực `.login` | 026, 027 | OBSERVED |
| NF-09 | UDP DoS → 147.32.96.69:161 theo lệnh `.udpflood`; SYN/ACK flood được lệnh nhưng không phát | 028, 029 | OBSERVED |
| NF-10 | Flood tự làm mất C2 (Ping timeout) rồi bot kết nối lại server khác | 030 | INFERRED |
| NF-11 | Dò proxy vào máy nhiễm khi bot vào IRC (bối cảnh, không phải hành vi bot) | 031 | INFERRED |
