### Independent forensic review — S04-UDP8 tại `35b5111`

Mình đã kiểm trực tiếp PCAP S04 gốc `botnet-capture-20110815-rbot-dos.pcap`, SHA-256 `6cdc582e723ef70eff0717d890e3ff62d96e21418cf934b14ad0a9b182781ee8`. EVD-027/028 khớp PCAP. Frame 448 là lệnh IRC chỉ tới `147.32.96.69:161`. Frame 449 là fragment đầu sau lệnh 1,666 ms, frame 451 ráp thành UDP stream 8, `147.32.84.165:1043 → 147.32.96.69:161`. Frame 464 là IRC acknowledgement từ bot về server. Không quan sát được UDP reply từ target. Connection start `2011-08-15T10:32:37.252098Z` thuộc window `[10:32, 10:33) UTC`. Hai rule dùng số đo toàn lifecycle của flow trong window này.

- **`S04:RULE-006` · `E-7d422713c326e47c823105b76f96253801d608f900d525a9d11a2f5eae13de8c` — POSITIVE.** Raw fragment reassembly có kiểm UDP checksum cho **172.307.588 byte UDP payload chiều đi**, vượt 10 MiB. Handoff v1.1 bind `csv_record:56`, lock `9b8c8bd04f200ec83714cc19dc9d31b9d186222d3e591547d6a15022f31be89b`.
- **`S04:RULE-007` · `E-5b2ff065f156d00bc55499219fbe10c4e593e4d27f8a8f8a218ff2cd3d1237f5` — POSITIVE.** Raw Python tái lập **115.218 UDP datagram / 1.134,477642 s = 101,560397/s**, với **0** responder packet, ratio **0,0**. Các số đo đạt ngưỡng 500 datagram, 1 s, 100/s và ratio ≤0,05. Handoff bind `csv_record:57`, lock `6342145fe8f58f550c81d4354507fb56bc24103a05304210da492ba96af4aaf6`.

Kiểm sensitivity cho RULE-007 cho **99,731764/s ở 10 ms** và **101,560397/s ở 0,1/1/30 s**. Trần 10 ms bỏ 5.349 datagram, gồm cặp 256154/256155 cách 37,998 ms có UDP checksum hợp lệ, làm dời mốc cuối. Cách ghép dựa vào IPv4 ID, offset, độ dài, checksum và bằng chứng về gap của cặp fragment, sau đó mới đối chiếu ngưỡng rule. Ở phép đo chính, 115.218 checksum hợp lệ, **0 absent và 0 mismatch**.

Nguồn chung gồm PCAP trên, frames 448/449/451/464/256155/256169, catalog `S04-UDP8`, EVD-027/028 và adapter `outbound_flow/units.csv` SHA-256 `adbbb8f870ad84938cf8ed8b358b9abf93db82fcd21e951f9198893fd57f1ec7`. TShark cho 255.277 IPv4 fragments và 115.274 datagram. So completion frame với raw Python cho 300 frame riêng về phía TShark và 244 frame riêng về phía Python, chênh ròng +56. Tail lặp frame 452 được TShark trỏ tới frame 152652 sau 655,393628 giây, minh họa ảnh hưởng của IP ID tái sử dụng lên reassembly association. Python khớp số đếm và payload Zeek được handoff ghi nhận. Để đối chiếu từng khác biệt theo đúng implementation Zeek cần original extraction trace.

Mình cũng đối chiếu đủ 28 unit RULE-006 trong frozen adapter. Phân bố là **1 ALERT, 21 NO_ALERT, 6 UNKNOWN prediction**, cả 28 truth label vẫn UNKNOWN trong snapshot PR. Nhờ Lâm ghi rõ ba mức ở `final_validation.md`. Manifest hiện chứng minh census của frozen output. Các universe và independent performance còn **BLOCKED_BY_DATA**, metrics độc lập giữ N/A. Hai quyết định cùng một flow development. Victim impact vẫn UNCONFIRMED.

- Reviewer: [Thi điền tên khi ký]
- Review UTC: [Thi điền thời điểm ký, ISO 8601 UTC]

[Catalog EVD-027/028](https://github.com/phuclam1908/NT140/blob/35b5111b00ac9985750bd8d43981634e9c5e25e5/analysis/network-forensics/S04/packet_evidence.md) · [Section 4 handoff v1.1](https://github.com/phuclam1908/NT140/blob/8ee22a341b6ddf738afeff63f2e1214fec887187/reports/section4/quy/handoff_to_lam.md)
