# Data Consistency Check — S04 (Rbot, `botnet-capture-20110815-rbot-dos.pcap`)

**Lệnh:** `python scripts/consistency_check.py datasets/scenario-04-rbot/pcap/botnet-capture-20110815-rbot-dos.pcap --scenario S04 --out analysis/network-forensics/S04 --repo-root .` (≈ 46 s, chạy 2026-11-24)
**Bảng đầy đủ:** [`consistency_values.csv`](consistency_values.csv). Bảng có 3 cột chính: `script_value` (lấy từ output của `forensics_extract.py`), `independent_value` (lệnh TShark/capinfos/Zeek độc lập), `match`.

**Kết quả:** 41 dòng; **38 khớp**, 3 lệch. Cả 3 dòng lệch đều đã có giải thích bên dưới.

## 1. Các nhóm đã khớp

| Nhóm | Dòng kiểm | Kết quả |
|---|---|---|
| Metadata | packet 256 712; đầu/cuối UTC; thời lượng 3 971.008534 s | khớp capinfos |
| Stream | TCP 159, UDP 13 | khớp `tshark -qz conv,tcp/udp` |
| Protocol hierarchy | 25/25 dòng giống hệt | — |
| Conversation | 9/10 IP top khớp số frame (85.190.0.3 = 414, 147.32.80.9 = 337, 82.96.64.4 = 165, 86.65.39.15 = 137…) | 147.32.96.69 lệch, xem §2.1 |
| DNS | 273 query, 64 response, 0 NXDOMAIN, 272 query duy nhất, `dns_findings` = 272 | khớp |
| HTTP/SMTP | 0 / 0 | khớp; S04 không có HTTP/SMTP |
| IRC | 101 packet `irc`; 90 packet chứa `NICK `/`USER `/`JOIN #`/`PRIVMSG` | khớp |
| Payload | 6 stream có payload = tổng `protocol_by_payload.csv` | khớp; lọc độc lập `tcp.len>0 && tcp.flags.reset==0 && !icmp` |
| Flood | 255 277 packet tới 147.32.96.69 | khớp với `ip.dst==147.32.96.69 && ip.proto==17 && !icmp` |
| SHA-256 | PCAP = `datasets/dataset_manifest.csv` = `configs/scenarios.json` | khớp |
| Zeek | conn.log 191 dòng; 190 conn ghép vào stream + 1 conn ICMP = 191; `http.log` 0 (file không tồn tại vì không có HTTP); `dns.log` 297 | khớp |

## 2. Các dòng lệch và giải thích

### 2.1 `conv_ip_frames[147.32.96.69]`: 115 274 vs 255 277

- 115 274 là số packet của **UDP stream** flood. TShark chỉ đưa vào `udp.stream` những datagram ráp được, mỗi datagram tính 1 frame.
- 255 277 là số **packet IP** tới đích: 139 451 phân mảnh đầu + 115 826 phân mảnh sau.
- Hai con số dùng hai đơn vị khác nhau. Không phải lỗi. Dòng `flood packets` (đơn vị packet IP) khớp chính xác 255 277.

### 2.2 `dns_query_retrans_flag`: 129 vs 232

TShark và script định nghĩa "gửi lại" khác nhau:
- TShark chỉ gắn `dns.retransmission` khi cùng transaction ID xuất hiện lại **trong 5 s** (preference `dns.retransmission_timer: 5`, xem `tshark -G defaultprefs`), và reset sau khi có response.
- Script coi mọi query trùng (ID, tên, 5-tuple) là gửi lại, không giới hạn thời gian. Bot giữ cùng ID qua nhiều phút khi lặp hỏi `irc.freenode.net` trong lúc flood.
- Chạy lại với `-o dns.retransmission_timer:1000000` cho 205. 27 dòng còn lại là query có cùng ID với query trước đó **đã được trả lời** (script đếm 29 trường hợp như vậy). TShark coi đó là transaction mới.
- Không ảnh hưởng số query duy nhất (272 khớp).

### 2.3 `dup_packets_<1ms`: 181 vs 184

Cửa sổ 1 ms là ngưỡng. 3 gói nằm sát ngưỡng. Ngoài ra còn 230 gói lặp `ip.id` trong khoảng 1 ms–2 s và 84 372 gói lặp sau ≥ 2 s. Nhóm ≥ 2 s gần như chắc chắn là `ip.id` quay vòng của flood (65 445 giá trị khác nhau cho 255 277 packet), **không** phải bản sao capture.

## 3. Packet ↔ Zeek

Chi tiết ở `wireshark_zeek_crosscheck.csv` và `../zeek_crosscheck.md`.

| Match | TCP stream | UDP stream |
|---|---:|---:|
| 1:1 | 155 | 9 |
| 1:2 | 4 (S0 3, REJ 1) | 1 |
| 1:>3 | 0 | 3 (NBNS/DNS: TShark gộp cả capture theo 5-tuple, Zeek tách theo timeout) |
| none | 0 | 0 |

Có 7 stream mà Zeek đảo chiều orig/resp (history `^`): NBNS 137↔137 và gói lẻ. Bản đầu của script so khớp theo chiều nên đánh dấu nhầm 7 stream này là "none". Đã sửa: giờ tra cả hai chiều và ghi cột `zeek_orientation`.
