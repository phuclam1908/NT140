# Data Consistency Check — S13 (`botnet-capture-20110815-fast-flux-2.pcap`)

**Lệnh:** `python scripts/consistency_check.py datasets/scenario-13-virut/pcap/botnet-capture-20110815-fast-flux-2.pcap --scenario S13 --out analysis/network-forensics/S13 --repo-root .` (≈ 128 s, 2026-11-24)
**Bảng đầy đủ:** [`consistency_values.csv`](consistency_values.csv) — 48 dòng; **46 khớp**, 2 lệch (giải thích ở §2).

## 1. Các nhóm đã khớp

| Nhóm | Giá trị | Nguồn độc lập |
|---|---|---|
| Metadata | 440 625 packet; 15:17:05.350965Z → 07:35:10.798352Z; 58 685.447387 s | capinfos |
| Stream | TCP 75 871, UDP 2 782 | `tshark -qz conv` |
| Protocol hierarchy | 66/66 dòng giống | — |
| Conversation top 10 | 10/10 khớp (184.173.217.40 = 192 496 frame; 212.117.171.138 = 70 805; 147.32.80.9 = 22 726…) | `-qz conv,ip` |
| DNS | 15 192 query, 7 524 response, 128 NXDOMAIN, 7 647 query duy nhất | lọc `dns && !icmp` |
| HTTP | 2 659 request. 2 609 do dissector nhận ra, 50 nhờ heuristic payload trên port 88 + 6667 | `-d tcp.port==88,http -d tcp.port==6667,http` |
| SMTP | 1 489 packet lệnh; 139 phản hồi 235; 0 phản hồi 535 | `smtp.req.command`, `smtp.response.code` |
| IRC | 126 packet nhãn `irc`; **0** packet có `NICK `/`USER `/`JOIN #`/`PRIVMSG` | `tcp.payload contains` |
| Payload | 3 473 stream; 50 stream HTTP trên port 88/6667 | lọc độc lập |
| Flood/scan | 3 nhóm flood top, 3 nhóm quét top khớp số packet và số đích | filter trong `flood_candidates.csv` / `scan_candidates.csv` |
| SHA-256 | PCAP = manifest = config | — |
| Zeek | conn 88 048 = 87 960 ghép vào stream + 88 ICMP; `http.log` 2 587; `dns.log` 15 447 | đếm dòng log |

## 2. Lệch

1. **`dns_query_retrans_flag` 7 658 vs 7 668.** Hai bên định nghĩa "gửi lại" khác nhau, giống S04 §2.2. Trong 123 lần gửi lại mà script đếm, 79 có query trước đó đã được trả lời.
2. **`dup_packets_<1ms` 138 676 vs 138 706.** Lệch do ngưỡng (giống S01: 97 742 vs 97 768). Ngoài ra còn 80 511 gói lặp trong 1 ms–2 s và 20 563 gói lặp sau ≥ 2 s. Nhóm ≥ 2 s nhiều khả năng là `ip.id` quay vòng.

## 3. Ghi chú quan trọng khi dùng số liệu

- **"Flood candidate" 147.32.80.9 (UDP, 15 178 packet) là DNS tới resolver, không phải tấn công.**
  - Heuristic flood (≥ 100 pps trong ≥ 1 giây và ≥ 500 packet) đánh dấu nhóm này vì đỉnh MX lookup lúc 15:22:47Z.
  - 15 178 packet là một chiều (máy nhiễm → resolver, còn lẫn bản sao capture), trải trên 58 394 s. Cả hai chiều có 22 711 packet; khử bản sao còn 15 164 (`top_destinations.csv`).
  - Không gọi đây là DDoS. Đây là ví dụ false positive của heuristic chỉ dựa vào tốc độ (ghi lại cho Quý).
- **`http_requests.csv` có 1 dòng `wireshark_label=ICMP`** (frame 186954). Đó là header HTTP nằm trong phần trích của một gói ICMP lỗi, không phải transaction. `validate_alerts.py` đã bỏ dòng này khỏi danh sách FN.
- **Zeek HTTP:**
  - 2 587/2 587 dòng `http.log` ghép được với request TShark (theo 4-tuple + method + thứ tự).
  - 358 dòng có path khác nhau: Zeek giải mã `%xx` và cắt URI dài.
  - TShark có 72 request mà Zeek không có:
    - 61 request HTTP đi **vào** máy nhiễm qua SOCKS5 (webmail Live)
    - Ngược lại, 1 request vào máy nhiễm từ 90.177.113.3 tới tcp/3389 (`GET http://www.yahoo.com/`, frame 205371) **có** trong `http.log`, nhưng bị matrix của Quý loại vì matrix chỉ lấy request do máy nhiễm khởi tạo
    - 10 SSDP (UDP)
    - 1 ICMP-quoted
- **Zeek DNS:** 7 643/7 647 query TShark ghép được. Zeek có 7 804 dòng thừa, cùng cỡ với 7 545 bản sao capture mà script đã khử. Zeek ghi riêng từng bản sao; 259 dòng còn lại chưa phân rã.
