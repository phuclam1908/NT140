# Network Overview — S04 (CTU-13 Scenario 4 / Rbot, capture Botnet-45)

**Người phụ trách:** Thương — Network Forensics · **Cập nhật:** 2026-11-24 · **Nguồn số liệu:** output của `scripts/forensics_extract.py --scenario S04` (TShark 4.6.9) trong thư mục này. Các số đã được đối chiếu độc lập ở [`data_consistency_check.md`](data_consistency_check.md), lệnh tái lập ở [`REPRODUCE.md`](REPRODUCE.md), ground truth ở [`ground_truth_from_readme.md`](ground_truth_from_readme.md).

> **Đơn vị** (không thay thế nhau):
> - **packet** — mỗi phân mảnh IP là 1 packet
> - **UDP datagram đã ráp** — TShark ráp phân mảnh lại
> - **TCP/UDP stream** — `tcp.stream`/`udp.stream`
> - **Zeek conn**
> - **dòng IRC** — 1 lệnh hoặc 1 dòng phản hồi trong payload
>
> Thời gian là UTC ISO 8601; *rel* là số giây tính từ packet đầu (`10:13:59.936948Z`).

## 1. Metadata capture

| Mục | Giá trị |
|---|---|
| File | `botnet-capture-20110815-rbot-dos.pcap` — 222 379 082 byte, pcap/Ethernet, snaplen 65 535 |
| SHA-256 / SHA-1 | `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8` / `0ff9300ff2c7aa10fcf4470d53a2b0e83d4a9679` |
| Packet đầu / cuối | `2011-08-15T10:13:59.936948Z` / `2011-08-15T11:20:10.945482Z` |
| Thời lượng | 3 971.008534 s (1 h 6 m 11 s) |
| Số packet | 256 712; `Strict time order: True` |
| Bản sao do capture | Chỉ 181 packet TCP+UDP được gắn cờ nghi bản sao (<1 ms, cùng `ip.id`). Rất ít so với S01 (≈ 97 742) |
| Phạm vi | Chỉ traffic của VM nhiễm (README: *"Capture with only the botnet traffic"*) |

**Nhận xét.**
- 99.4 % số packet (255 277/256 712) đi tới **một** IP là `147.32.96.69`. File này về bản chất là bản ghi của một cuộc UDP flood, kèm kênh IRC điều khiển nó.
- Số lượng nhỏ các phân tích khác (159 TCP stream) cho phép kiểm tay toàn bộ.

## 2. Các host

| Vai trò | IP | Định danh | Căn cứ |
|---|---|---|---|
| **Máy nhiễm** | 147.32.84.165 | MAC `08:00:27:b5:b7:19` (VirtualBox), cùng VM SARUMAN với S01 | IP theo README; MAC đo trong PCAP |
| Gateway | 147.32.84.1 | MAC `00:1e:49:db:19:c3` (Cisco) | 256 056 packet từ máy nhiễm có `eth.dst` này |
| Resolver nội bộ | 147.32.80.9 | — | 1 UDP stream, 337 packet DNS |
| Server nội bộ | 147.32.84.171 | MAC `00:12:3f:79:0a:65`, NetBIOS `CAMNEP-SERVER` | 2 phiên SMB tcp/139 (cùng server như S01) |
| IRC server (C2) | 86.65.39.15, 82.96.64.4 | `pratchett.freenode.net`, `kornbluth.freenode.net` (tên lấy từ dòng `:server 001` trong payload) | frame 34, 256202 |
| Người điều khiển | (qua IRC) | nick `pepe...[len=6]`, hostmask `~kvi...[len=6]@cmpgw-27.felk.cvut.cz` | frame 280 (JOIN), 290 (`.login`) |
| **Đích flood** | 147.32.96.69 | — | nhận 255 277 packet, **gửi 0 packet** |
| Dò từ bên ngoài | 85.190.0.3 | — | 138 TCP stream vào máy nhiễm, tất cả REJ |
| Host nội bộ khác | 147.32.84.79 (SNMP GET community `public` vào máy nhiễm, Zeek `snmp.log`), 147.32.96.45 (FTP vào, 8 REJ), 192.168.88.121/.148 (NBNS/UPnP) | — | traffic nền của mạng phòng lab |

## 3. Protocol distribution (`protocol_hierarchy.txt`, đơn vị packet)

| Giao thức (TShark) | Packet | Byte | Ghi chú |
|---|---:|---:|---|
| IP | 256 502 | 218 259 066 | |
| └ IP `data` (phân mảnh không phải đầu) | 140 003 | 210 727 415 | phân mảnh UDP của flood, TShark đặt dưới IP |
| └ UDP | 115 659 | 7 443 452 | gồm 115 275 `data` (datagram flood đã ráp), 337 DNS, 24 NBNS, 19 browser, 4 SNMP |
| └ TCP | 830 | 87 101 | 101 IRC, 32 NBSS/SMB, 4 `data` |
| └ ICMP | 10 | 1 098 | port-unreachable trả lời SNMP GET của 147.32.84.79 |
| ARP | 210 | 12 600 | |

## 4. Kết nối của máy nhiễm (đơn vị: TCP/UDP stream)

**TCP: 159 stream.** Trạng thái: REJ 149, EST_FIN 5, S0 3, EST_OPEN 1, PARTIAL 1.

| Nhóm | Stream | Chiều | Trạng thái | Ý nghĩa |
|---|---:|---|---|---|
| 85.190.0.3 → .165, 28 port proxy (8080×16, 80×14, 3128×14, 8000×12, 1080×8…) | 138 | vào | REJ 138 | xem §7 |
| .165 → IRC tcp/6667 | 2 | ra | EST_FIN 1, EST_OPEN 1 | kênh C2 (payload IRC) |
| IRC server → .165 tcp/113 (ident) | 2 | vào | EST_FIN 2 | ident lookup khi đăng ký IRC |
| .165 → 147.32.84.171 tcp/139 | 2 | ra | EST_FIN 2 | SMB nội bộ (nền) |
| 147.32.96.45 → .165 tcp/21 | 8 | vào | REJ 8 | nền, giống S01 |
| 186.19.120.113 → .165 tcp/5900 | 3 | vào | REJ 3 | dò VNC từ Internet |
| .165 → 192.168.88.148 tcp/2869 | 3 | ra | S0 3 | UPnP (nền) |
| .165 → 195.113.232.90 tcp/80 | 1 | ra | PARTIAL | gói sót lại lúc capture bắt đầu (frame 1–2) |

**UDP: 13 stream.**
- 1 stream flood (.165:1043 → 147.32.96.69:161), 115 274 datagram đã ráp
- 1 stream DNS (.165:1025 → 147.32.80.9:53), 337 packet
- còn lại là NBNS/NetBIOS/SNMP nền

**Payload theo stream** (`protocol_by_payload.csv`): chỉ 6 TCP stream có payload (IRC 2, SMB 2, text-other 2 = ident tcp/113). **Không** có stream nào bị Wireshark gắn nhãn sai so với payload.

## 5. IRC C2 và tấn công (đơn vị: dòng IRC trong payload)

**Bằng chứng IRC thật** (yêu cầu §2.8 của prompt; đủ cả 5 loại):
- **NICK** — frame 19, `NICK Pepe…[len=10]`
- **USER** — frame 19, `USER ghnn...[len=6] 0 0 :Pepe…`
- **JOIN** — frame 253, `JOIN #zar...[len=9]`; server xác nhận ở frame 261
- **PRIVMSG** — 35 dòng do bot gửi, 10 dòng lệnh của người điều khiển
- **PING/PONG** — 17 cặp
- cách đếm: khử 76 segment TCP bị capture 2 lần (cùng `tcp.seq_raw`)
- **server message `:`** — `:pratchett.freenode.net 001 Pepe… :Welcome to the freenode Internet Relay Chat Network` (frame 34)

Có 90 packet chứa từ khóa IRC (`NICK `/`USER `/`JOIN #`/`PRIVMSG`). Zeek cũng gán `service=irc` cho cả 2 stream và ghi 12 dòng `irc.log`.

**Chuỗi lệnh → hành động** (thời gian UTC; *Δ* tính từ lệnh):

| Frame | Thời gian | Lệnh của `pepe...[len=6]` | Bot trả lời (frame) | Packet thật tới 147.32.96.69 |
|---|---|---|---|---|
| 290 | 10:20:50.862784 | `.login <che>` | 291 *"Password Accettata"* | — |
| 294 | 10:20:55.726312 | `.netinfo` | 295 IP 147.32.84.165 | — |
| 354 | 10:27:59.558527 | `.synflood 147.32.96.69 22 3600` | 355 *"Done with flood (0KB/sec)"*, 358 *"Flooding … 3600 seconds"* | **0 TCP** (`ip.dst==147.32.96.69 && tcp` → 0) |
| 361 | 10:28:48.364245 | `.synflood` (lặp) | 362, 365 (như trên) | **0 TCP** |
| 371 | 10:29:46.279397 | `.tcpflood ack 147.32.96.69 22 3600` | 372 *"Error sending packets … Packets sent: 0"* | **0 TCP** |
| 448 | 10:32:37.250252 | `.udpflood 147.32.96.69 100000 1500 10 161` | 464 *"Sending 100000 packets … Delay: 10(ms)"* | **frame 449 tại 10:32:37.251918 (Δ = 1.666 ms)** |

Hai lệnh SYN flood và lệnh ACK flood **không sinh packet nào**. Bot tự ghi lại lỗi này trong log gửi qua IRC lúc 10:52: *"[SYN]: Send error: <10004>"* ở frame 256494 và 256503. Kết luận: OBSERVED, chỉ có UDP flood xảy ra trên dây.

**UDP flood** (lọc `ip.dst==147.32.96.69 && ip.proto==17 && !icmp`):

| Đại lượng | Giá trị | Ghi chú |
|---|---|---|
| Packet (phân mảnh IP) | 255 277 | gồm 139 451 phân mảnh đầu (MF=1, offset 0) + 115 826 phân mảnh sau (offset 1480) |
| Datagram TShark ráp được | 115 274 | `udp.dstport==161`; Zeek ghi 1 conn với `orig_pkts` 115 218 |
| Nguồn → đích | 147.32.84.165:1043 → 147.32.96.69:161 | cùng 1 source port; payload **không** phải SNMP (`snmp` → 0) |
| Kích thước | UDP length 1 499–1 508 byte | ≈ 1 500 byte như lệnh |
| Khoảng thời gian | 10:32:37.251918Z → 10:51:32.188977Z (frame 449 → 256169) | ≥ 100 pps liên tục 10:32:37 → 10:50:58 (1 102 giây có ≥ 100 pps) |
| Đỉnh | 252 packet/s, 198 356 byte/s (10:32:38) | |
| Tốc độ ổn định | ≈ 13 700–14 500 packet/phút, ≈ 11.8 MB/phút (`io,stat,60`) | cao gấp khoảng 5 lần giới hạn *"40kBps"* trong README |
| Kết thúc theo log bot | *"[08-15-2011 13:50:58] [UDP]: Finished sending packets"* (frame 256476), tức 10:50:58Z theo đồng hồ VM UTC+3 | sau 10:50:58 còn ≈ 30 packet/s tới 10:51:32 |
| Phản hồi từ đích | 0 packet | không ICMP unreachable, không gì cả |

Chênh lệch "100 000 packet" (lệnh) với 139 451 phân mảnh đầu là **UNCONFIRMED**. `ip.id` quay vòng (65 445 giá trị khác nhau), nên không tách được datagram gửi lặp. Mức nhận định cho tấn công:
- **OBSERVED**: lệnh, phản hồi của bot và packet trên dây đều khớp. Đây là "DDoS/DoS" có đủ ≥ 2 đặc trưng độc lập: lệnh C2 + khối lượng UDP một chiều + bot tự xác nhận.
- **UNCONFIRMED**: tác động lên 147.32.96.69. README cũng tự nói *"not sure if it was successful"*.

## 6. DNS (đơn vị: query sau khử trùng capture)

| Tên | Query | Có trả lời | Không trả lời | A record | Ghi chú |
|---|---:|---:|---:|---|---|
| `irc.freenode.net` | 265 | 62 | 203 | 16 IP xoay vòng (round-robin) | bot tìm IRC server |
| `dl.javafx.com` | 7 | 2 | 5 | 137.254.16.78 | Java updater của VM, nền |

Tổng: 273 query thô, 272 sau khử trùng (1 bản sao), 64 response. Không có NXDOMAIN.

**Theo pha:**
- trước flood: 2 query, 1 response
- trong flood (10:32:37 → 10:50:59): **250 query, 60 response**
- sau flood: 21 query, 3 response

## 7. Ảnh hưởng của flood lên chính kênh C2 (INFERRED)

1. 10:40:17.570258Z (frame 107926–107927): IRC server gửi `QUIT :Ping timeout: 276 seconds` và `ERROR :Closing Link`. Bot đã gửi PONG ở 10:35:05 và 10:37:41 (frame 36163, 72153), nhưng server không nhận được.
2. Từ 10:40 tới 10:51 bot hỏi `irc.freenode.net` khoảng 20 lần/phút (§6). Đa số query không có trả lời, và **không có SYN mới nào tới port 6667**.
3. 10:51:32.266522Z, ngay khi flood dừng, bot kết nối lại IRC server khác (82.96.64.4) với nick mới (frame 256187). Người điều khiển `.login` lại (frame 256445) và yêu cầu `.log` (frame 256457). Bot trả 24 dòng log (`[LOG]: Begin`, 22 dòng có dấu thời gian, `List complete`; frame 256458–256527).

**Diễn giải.**
- Lưu lượng flood (≈ 197 kB/s đo ở VM) vượt xa giới hạn 40 kB/s của thí nghiệm. Rất có thể bộ giới hạn băng thông đặt sau điểm capture đã làm rơi cả PONG và DNS của chính bot.
- Mức INFERRED: thứ tự thời gian khớp, nhưng không có capture phía sau bộ giới hạn để chứng minh.

**85.190.0.3 dò proxy (INFERRED: hệ thống chống proxy của mạng IRC).**
- 2 đợt, mỗi đợt 207 packet: 10:15:29 (0.24 s sau kết nối IRC lúc 10:15:28.918915) và 10:51:32 (ngay sau kết nối lại lúc 10:51:32.266522).
- 28 port proxy (80/3128/8080/1080/8000…), không đợt nào khác.
- Thời điểm trùng với từng lần bot vào IRC. Đây là đặc trưng độc lập thứ hai bên cạnh danh sách port proxy, nên **không** coi là bot quét. Chiều của traffic cũng là **vào** máy nhiễm.

## 8. Ứng viên bàn giao (Thi / Quý)

| # | Đối tượng | Mức | Bằng chứng | EVD |
|---|---|---|---|---|
| 1 | IRC C2 `#zar...[len=9]` trên freenode (86.65.39.15, 82.96.64.4:6667) | OBSERVED | NICK/USER/JOIN/PRIVMSG/PING + lệnh `.udpflood` | EVD-026, EVD-027 |
| 2 | UDP flood → 147.32.96.69:161 | OBSERVED | 255 277 packet, 1.666 ms sau lệnh, bot tự báo | EVD-028 |
| 3 | SYN/ACK flood được lệnh nhưng không phát | OBSERVED | 0 TCP tới đích; bot báo `Send error <10004>` | EVD-029 |
| 4 | Mất kênh C2 do chính flood | INFERRED | Ping timeout 10:40:17; reconnect 10:51:32 | EVD-030 |
| 5 | 85.190.0.3 dò proxy khi bot vào IRC | INFERRED | 2 đợt × 207 packet, trùng thời điểm kết nối IRC | EVD-031 |

## 9. Giới hạn quan sát

1. PCAP chỉ chứa thí nghiệm UDP. Hai thí nghiệm ICMP mà README mô tả nằm ở hai file khác, không có trong dataset.
2. Không có traffic sau bộ giới hạn băng thông, nên không đo được bao nhiêu packet flood thực sự rời mạng CTU.
3. Không có HTTP, nên 3 detector HTTP của Quý **không chạy được** trên S04 (crash vì thiếu `http.log`). Xem `../detector_validation/detector_validation.md`.
4. Mốc thời gian README lệch PCAP khoảng 7–13 phút (xem `ground_truth_from_readme.md`). Báo cáo này dùng giờ packet.
