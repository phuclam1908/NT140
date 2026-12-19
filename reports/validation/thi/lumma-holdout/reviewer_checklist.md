# Reviewer checklist · Lumma hold-out

## Thi xác nhận trước khi mở PR

- [x] Xác nhận PR chỉ công bố kết quả replay và draft review. Giữ ground truth chưa ký và metric N/A.
- [x] Kiểm danh sách file trong diff của PR và vùng staged. PR chỉ công bố bản tóm tắt audit và checklist, với mô tả PR nêu phạm vi công bố. Kiểm quyền phân phối mọi artefact bổ sung. Giữ packet tables, logs, payload, packet index, sink/source associations chi tiết và bộ PCAP trong kênh review nội bộ.
- [x] Xác nhận tám T1571 là target-negative theo allowlist đang khóa. Giữ benign control và negative-universe certification riêng.
  Đã đối chiếu tám đề xuất target-negative TCP/80 với census và allowlist khóa 80/443/8080 trong handoff. Thi đã xác nhận kết quả rà soát.
- [x] Xác nhận hai favicon T1105 sử dụng body, Referer, framing và completeness của chính transaction. Giữ C2 của chúng UNKNOWN trên cả hai profile.
  Đã đối chiếu receipt của hai favicon và nhãn C2 trên cả hai profile. Thi đã xác nhận kết quả rà soát.
- [x] Xác nhận hai chuỗi GET/POST là fingerprinting đã quan sát. Giữ liên hệ C2 ở mức giả thuyết cấp ca.
  Đã đối chiếu hai cặp GET/POST với receipt và báo cáo forensic trong handoff. Thi đã xác nhận kết quả rà soát.
- [x] Xác nhận giới hạn pre-registration, ba source record chưa có exact frame match, capture ngắn, TLS/QUIC, quyền truy cập log lịch sử trong PR.
- [x] Kiểm checksum cuối và yêu cầu Lâm hoặc reviewer độc lập chọn phạm vi chứng nhận. Reviewer phải khác rule author.
  SHA-256 của ZIP và 33 checksum thành phần đã khớp. Đã gửi yêu cầu Lâm review và chọn phạm vi chứng nhận ground truth độc lập. [Yêu cầu review](https://github.com/phuclam1908/NT140/pull/23#issuecomment-7858068676)

## Reviewer độc lập khi adjudicate

- [ ] Kiểm dataset SHA-256, cohort, event ID lịch sử, lock ID, đúng unit và direct association.
- [ ] Dùng nguồn truth riêng với hash/record, rationale, reviewer và UTC. Giữ UNKNOWN khi chứng cứ chưa đủ.
- [ ] Chứng nhận population theo schema của evaluator và xác nhận từng universe riêng. Công bố metric khi mẫu số, điều kiện completeness và loại control đều hợp lệ.
