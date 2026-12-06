# Ground truth từ README — S13 – Botnet-54 (malware family chưa xác nhận)

| Mục | Giá trị |
|---|---|
| Nguồn | `datasets/scenario-13-virut/pcap/README` (1 986 byte, SHA-256 `93cd63f011c79eaef16970d628256c9486013e2e4566c2430fa81e446a00ec9c`), README chính thức của Malware Capture Facility (CVUT) đi kèm PCAP |
| PCAP | `botnet-capture-20110815-fast-flux-2.pcap` — README ghi: *"Capture with only the botnet traffic. It is made public."* |
| Capture CTU | CTU-Malware-Capture-Botnet-54 (theo bảng CTU-13 / prompt; README không ghi số capture) |
| Người ghi | Thương — Network Forensics · 2026-11-24 |

> Giờ trong README là CEST = UTC+2 (`lun ago 15 … CEST 2011`); cột UTC do tôi quy đổi. Không chép email liên hệ trong README.

## 1. Máy nhiễm và cách gán nhãn

| Mục | README ghi | Ghi chú |
|---|---|---|
| Máy nhiễm | *"Windows XP Name: SARUMAN, IP: 147.32.84.165 (Label: Botnet)"* | Cùng VM với S01/S04 (MAC `08:00:27:b5:b7:19`) |
| Binary | *"e4f816462c4fc84bb250e2b1d295bf23_85f9a5247afbe51e64794193f1dd72eb_unpacked.exe"*, MD5 `85f9a5247afbe51e64794193f1dd72eb` | Chỉ là IOC; không tải/mở file `*_unpacked.exe.zip` |
| Tên malware | *"Probable Name: ?"* | **README không gọi là Virut.** Tên "Virut" chỉ có trong bảng CTU-13 / prompt nhóm |
| Nhãn flow | *"Put Botnet to the flows that come to or from the IP address 147.32.84.165"* | Nhãn theo IP, cho netflow của capture tổng `capture20110815-3.pcap` (không public) |
| Đặc điểm công bố | *"We are going to infect the VM with a fast-flux malware."*; *"Bandwith will be at 100kBps."* | "fast-flux" là **ý định** của người làm thí nghiệm, README không chứng minh |

## 2. Timeline README → UTC

| CEST (README) | UTC | Sự kiện |
|---|---|---|
| 15/08 17:14:41 | 15:14:41 | *"We started the overall capture."* |
| 15/08 17:18:01 | 15:18:01 | *"We started the bot"* |
| 16/08 09:35:05 | 07:35:05 | *"We stopped the VM and both captures."* |

**Mốc đo từ PCAP** (capinfos, UTC): packet đầu `2011-08-15T15:17:05.350965Z`, packet cuối `2011-08-16T07:35:10.798352Z`, 58 685.447387 s (16 h 18 m 5 s), 440 625 packet, `Strict time order: False`.

Lệch với README: PCAP bắt đầu 2 m 24 s sau mốc "overall capture" (bot capture có thể bắt đầu muộn hơn). Packet cuối muộn hơn mốc dừng **5.8 s**. DNS đầu tiên của bot lúc `15:18:56.012878Z` (frame 8), 55 s sau mốc *"started the bot"*. Mức khớp này tốt hơn nhiều so với S04.

## 3. Hành vi README công bố

README **không** có mục "Traffic Analysis" cho capture này. Điều duy nhất README nói về hành vi là chữ "fast-flux malware". Mọi hành vi trong `network_overview.md` vì vậy là **do tôi quan sát** từ packet và không có ground truth để đối chiếu:
- SMTP spam qua 587 và thử tới port 25 của MX
- kênh HTTP CB2 trên port 6667
- SOCKS5 trên port 65500
- POST `/ajax.php`
- traffic quảng cáo khối lượng lớn

## 4. Giới hạn của ground truth

1. Không có hash PCAP trong README; file lấy từ mirror do người dùng cung cấp. Tên file và nội dung khớp README; hash đang dùng ghi ở `datasets/dataset_manifest.csv`.
2. Manifest tuần 1 của Lâm ghi một file khác (`botnet-capture-20110815-virut.pcap`, 562 301 packet, SHA-256 `7a2f55e0…`). README chính thức không nhắc file này. Sai lệch được ghi ở handoff, không sửa file của Lâm.
3. README gọi đây là "fast-flux malware". Dữ liệu DNS trong PCAP **không** cho thấy fast-flux ở các domain bot dùng (xem `network_overview.md` §6). Kết luận "fast-flux" vì vậy **UNCONFIRMED**.
4. Tên họ malware ("Virut") không có trong README. Hạ tầng trong PCAP trùng nhiều với S01/Neris (`cross_scenario_forensics.md`). Báo cáo này không gán họ malware.
