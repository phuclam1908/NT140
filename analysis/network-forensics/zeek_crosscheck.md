# Wireshark/TShark ↔ Zeek crosscheck — S01, S04, S13

**Nguồn số liệu** (đều do `scripts/forensics_extract.py --scenario <SID>` sinh ra; lệnh Zeek ở `<SID>/REPRODUCE.md`):
- `<SID>/wireshark_zeek_crosscheck.csv` (S13: `.csv.gz`, > 5 MB nên được nén): 1 dòng = 1 TCP/UDP stream của TShark
- `<SID>/zeek_service_vs_payload.csv`
- `<SID>/zeek_http_compare.csv`
- `<SID>/zeek_compare_summary.json`

Zeek 9.0.1 (`zeek/zeek:lts`), `zeek -C -r <pcap> LogAscii::use_json=T`.

**Đơn vị.** Ba khái niệm dưới đây không bằng nhau và không được cộng lẫn:
- **TShark stream** (`tcp.stream` / `udp.stream`)
- **Zeek connection** (1 dòng `conn.log`)
- **HTTP transaction** (1 request)

## 1. Cách ghép

- Mỗi stream TShark được tra trong `conn.log` theo 5-tuple, **cả hai chiều**.
  - Zeek có thể đảo orig/resp khi không thấy SYN. Khi đó history có `^`, hoặc là cặp NBNS 137↔137.
  - Cột `zeek_orientation` ghi `same` hoặc `flipped`.
- Hai mốc thời gian:
  - Có một conn Zeek bắt đầu đúng lúc stream bắt đầu, sai số **1 ms**. Zeek `ts` = timestamp packet đầu.
  - Đếm mọi conn Zeek cùng 5-tuple nằm trong khoảng [đầu, cuối] của stream.
- `match_type` = `1:<số conn Zeek trong khoảng>`.
- **Lịch sử sửa.** Bản đầu dùng sai số 1 s và chỉ một chiều.
  - Hậu quả: 6–17 stream mỗi scenario bị đánh "none" do Zeek đảo chiều; một số SYN retry bị gộp sai.
  - Đã sửa trong `crosscheck_zeek()`, thêm `test_crosscheck_zeek_flipped_direction`.

## 2. Kết quả ghép stream ↔ conn

| | S01 | S04 | S13 |
|---|---:|---:|---:|
| TShark stream (TCP + UDP) | 15 617 | 172 | 78 653 |
| 1:1 | 4 880 | 164 | 70 551 |
| 1:2 | 10 092 | 5 | 7 888 |
| 1:≥3 | 645 | 3 | 214 |
| **none** | **0** | **0** | **0** |
| Zeek đảo chiều (`flipped` / `flipped/same`) | 12 | 7 | 17 |
| Zeek conn ghép vào stream | 31 611 | 190 | 87 960 |
| \+ Zeek conn ICMP (TShark không có stream ICMP) | 124 | 1 | 88 |
| = dòng `conn.log` | **31 735** ✔ | **191** ✔ | **88 048** ✔ |

Mọi dòng `conn.log` đều được giải thích: mỗi dòng hoặc thuộc một stream TShark, hoặc là ICMP. Mọi stream TShark đều có ít nhất 1 conn Zeek.

### Vì sao có 1:n

| Nguyên nhân | Ví dụ (`tcp_state` → `zeek_conn_states`) | S01 | S04 | S13 |
|---|---|---:|---:|---:|
| SYN gửi lại sau timeout. TShark giữ 1 stream, Zeek tách mỗi lần thử thành 1 conn | `S0` → `S0;S0` | 9 733 | 3 | 6 995 |
| UDP cùng 5-tuple kéo dài. Zeek chia theo inactivity timeout (DNS tới resolver, NBNS 137↔137) | `-` → `SF;SF`, `S0;S0` | 309 + 637 (≥3) | 1 + 3 | 832 + 212 |
| Phiên TCP có SYN retry trước khi bắt tay thành công | `EST_FIN` → `S0;SF`, `EST_RST` → `S0;RSTO` | 25 | 0 | 16 |
| REJ rồi SYN lại cùng port | `REJ` → `S0;REJ` / `REJ;RSTRH` | — | 1 | 23 |

**Hệ quả cho người dùng `conn.log`.**
- Đếm "số kết nối" bằng Zeek cho S01 và S13 sẽ lớn hơn số stream TShark khoảng 2 lần, vì bot SYN lại port 25.
- Ngược lại, ở 184.173.217.40:443 (S13), TShark đã tách mỗi SYN sau RST thành stream riêng (64 118 stream). Hai công cụ cho cùng cỡ số.
- **Luôn ghi đơn vị.**

## 3. Nhãn dịch vụ Zeek ↔ payload

Ba nhãn được so sánh:
- `wireshark_label`: dissector của TShark, thường chọn theo port
- `payload_label`: suy từ byte đầu payload, do `forensics_extract.py` gán
- `zeek_service`: Zeek DPD

Đơn vị: TCP stream.

| Verdict | S01 | S04 | S13 |
|---|---:|---:|---:|
| Zeek khớp payload | 1 342 | 4 | 2 703 |
| Zeek không gắn nhãn (payload có nhận ra) | 288 | 0 | 511 |
| Zeek **khác** payload | 35 | 0 | 160 |
| Zeek gắn nhãn, payload không nhận ra (`binary`) | 1 | 0 | 71 |
| Không có payload / cả hai không biết | 11 193 | 155 | 72 426 |

**Điểm cần nhớ.**
1. **tcp/6667 ở S01/S13 là HTTP, không phải IRC.**
   - Wireshark gắn nhãn `IRC` theo port. Zeek DPD gắn đúng `http` (S01: 31 stream, S13: 44).
   - Ở **S04**, 6667 là IRC thật: Wireshark `IRC`, payload `IRC`, Zeek `irc` (2 stream có payload). Đây là trường hợp duy nhất trong 3 scenario mà "IRC" đúng nghĩa.
2. **tcp/65500 (SOCKS5)**
   - Zeek không có analyzer SOCKS5 trên port lạ: 261 (S01) / 490 (S13) stream không có nhãn.
   - 35 / 160 stream bị gắn `dce_rpc`, `ntlm/dce_rpc` hoặc `gssapi/dce_rpc`. Lý do: bên trong tunnel có SMB/RPC của người điều khiển, Zeek nhận ra lớp bên trong.
   - Detector dựa `service` sẽ thấy "DCE-RPC tới Internet" mà không biết đó là proxy.
3. **tcp/88 là HTTP.** Wireshark gắn `KRB5` theo port. Zeek DPD gắn `http`. Payload là `GET /bd.jpg …`.
4. **tcp/3389 ở S13.**
   - 70 stream RDP vào từ 209.173.182.133: payload `binary` (TPKT), Zeek gắn `rdp`.
   - 1 stream HTTP (`GET http://www.yahoo.com/`, dò proxy): Zeek gắn đúng `http`.
5. **S04 không có dòng "khác".** 155/159 TCP stream không có payload (REJ từ dò proxy).

## 4. HTTP: TShark ↔ `http.log`

Ghép theo 4-tuple + method + thứ tự trong stream. Đơn vị: HTTP transaction.

| | S01 | S04 | S13 |
|---|---:|---:|---:|
| Request TShark (dissector + decode-as theo payload) | 1 393 | 0 | 2 659 |
| Dòng `http.log` | 1 377 | 0 (file không tồn tại) | 2 587 |
| Ghép được | 1 377 | — | 2 587 |
| — trong đó path khác (Zeek giải mã `%xx`, cắt URI dài) | 79 | — | 358 |
| Chỉ TShark có | 16 = HTTP 10 + SSDP 6 | — | 72 = HTTP 61 + SSDP 10 + ICMP 1 |
| Chỉ Zeek có | 0 | — | 0 |

**Phần "chỉ TShark có".**
- **HTTP 10 (S01) / 61 (S13):** request đi **vào** máy nhiễm bên trong stream SOCKS5 (`tcp.srcport==65500`), như `login.live.com` và `mail.live.com`.
  - Zeek không dựng HTTP bên trong tunnel.
  - Đây là đường proxy của người điều khiển. Detector dựa `http.log` không bao giờ thấy được (xem `detector_validation/detector_validation.md` §4).
- **SSDP:** HTTP-over-UDP multicast, lành tính. Zeek không log.
- **ICMP 1 (S13):** header HTTP nằm trong phần trích của gói ICMP lỗi. Không phải transaction.

## 5. DNS: TShark ↔ `dns.log`

Đơn vị: query duy nhất của TShark (sau khi khử bản sao capture) và dòng `dns.log`.

| | S01 | S04 | S13 |
|---|---:|---:|---:|
| Query duy nhất (TShark) | 42 669 | 272 | 7 647 |
| Dòng `dns.log` (có query) | 59 413 (58 778) | 297 (284) | 15 447 (15 402) |
| Ghép theo 5-tuple + trans_id + query | 42 669 | 272 | 7 643 |
| Chỉ TShark | 0 | 0 | 4 |
| Chỉ Zeek | 16 744 | 25 | 7 804 |
| Tên miền khác nhau TShark / Zeek | 7 212 / 7 216 | 2 / 4 | 1 673 / 1 676 |
| NXDOMAIN TShark / Zeek | 330 / 330 | 0 / 0 | 128 / 128 |

**Vì sao Zeek nhiều dòng hơn** (đếm lại từ `dns.log` JSON theo `id.resp_p`):
- **NBNS (udp/137) cũng được Zeek ghi vào `dns.log`**: S01 296 dòng, S04 24, S13 246. TShark tách NBNS thành dissector riêng nên script không đếm. Các tên chỉ có ở Zeek (`WPAD`, `WORKGROUP`, `CAMNEP-SERVER`, `SARUMAN`…) đều từ NBNS.
- **Bản sao capture** (gói lặp < 1 ms) được Zeek ghi riêng, script gộp. S13: 15 200 dòng udp/53 − 7 643 ghép được = 7 557, gần bằng 7 545 bản sao capture mà script khử (`extract_summary.json`). S04: 273 − 272 = 1.
- Chênh lệch tên (`DL.JAVAFX.COM` vs `dl.javafx.com`) là do Zeek giữ nguyên chữ hoa/thường; script chuẩn hóa chữ thường.
- 4 query S13 "chỉ TShark" (và 12 dòng udp/53 Zeek còn dư) **chưa phân rã**; quá nhỏ để ảnh hưởng kết luận.
- Hai bên **khớp hoàn toàn số NXDOMAIN**. Nên dùng chỉ số này để đối chiếu nhanh.

## 6. Kết luận cho nhóm

- Zeek và TShark **nhất quán** trên cả 3 PCAP, sau khi giải thích đủ 4 nguồn lệch:
  1. SYN retry / UDP timeout
  2. đảo chiều
  3. HTTP trong tunnel
  4. DNS lặp
- Không có conn Zeek nào "mồ côi", không có stream TShark nào không có conn Zeek.
- **Đừng dùng nhãn port của Wireshark** (`IRC` trên 6667, `KRB5` trên 88) làm ground truth giao thức. Zeek DPD đúng hơn port, nhưng vẫn sai với SOCKS5 (`dce_rpc`).
- Nhãn đáng tin nhất là `payload_label` trong `<SID>/protocol_by_payload.csv`.
