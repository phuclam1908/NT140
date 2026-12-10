# False-positive / false-negative case analysis

Một case chỉ mang TP/FP/TN/FN khi có nguồn ground truth độc lập đúng đơn vị và liên kết trực tiếp. UNKNOWN và NOT_APPLICABLE không được biến thành ô confusion matrix.

## Các nhóm cần adjudication (số cặp event/rule, có thể chồng lấp)

| Nhóm candidate | Số dòng ledger |
|---|---:|
| /ajax.php: C2 chưa được xác nhận, missing UA khác blank UA | 50 |
| CB2 không có R2-v1 alert: candidate missed event, chưa là FN | 75 |
| Executable-like transfers: MIME/MZ không chứng minh maliciousness hoặc execution | 40 |
| down.360safe.com/inst.exe: cần review benign installer/signature | 2 |

## FP: 0 case trong ledger

Chưa có case được adjudicate ở lớp này; đây không phải bằng chứng tỉ lệ lỗi bằng 0.


## FN: 0 case trong ledger

Chưa có case được adjudicate ở lớp này; đây không phải bằng chứng tỉ lệ lỗi bằng 0.


## UNKNOWN: 497 case trong ledger

- `S01:RULE-004` / `E-4158152a52e4eec54b6d00c3e29dc770475ea5f618d69239fcc9ab56bd27d2d3`: Cadence and response coverage support a periodicity observation; benign automation and unresolved application roles remain alternatives. Population-vs-sample SD-sensitive windows remain separately qualified. Evidence ``, ``; review `UNVERIFIED`.
- `S01:RULE-004` / `E-4829c9dcd6d9e0093b24b47db9ea06ea30c93d54ac40be0af53c8f11e656fcf8`: Cadence and response coverage support a periodicity observation; benign automation and unresolved application roles remain alternatives. Population-vs-sample SD-sensitive windows remain separately qualified. Evidence ``, ``; review `UNVERIFIED`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000001`: Updater/analytics context is a plausible benign alternative on an infected host; genuine origin and purpose are not independently established. Absence of an alert is not TN. Evidence `EVD-058`, ``; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000006`: Hex check-ins and paired timing are observed. Undecoded application semantics and irregular full-capture timing prevent a confirmed C2 or periodic-beaconing truth label. Evidence `EVD-008;EVD-055`, `request=541;response=559`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000008`: Hex check-ins and paired timing are observed. Undecoded application semantics and irregular full-capture timing prevent a confirmed C2 or periodic-beaconing truth label. Evidence `EVD-008;EVD-055`, `request=625;response=630`; review `PENDING`.
- `S01:T1071.001:baseline:development` / `S01:HTTP-L000011`: Hex check-ins and paired timing are observed. Undecoded application semantics and irregular full-capture timing prevent a confirmed C2 or periodic-beaconing truth label. Evidence `EVD-008;EVD-055`, `request=758;response=772`; review `PENDING`.

Danh sách đầy đủ, gồm AJAX, CB2 không alert, MZ/installer và Google/update candidates: [adjudication_ledger.csv](../adjudication_ledger.csv), [case_review.csv](case_review.csv). HTTP trong reverse tunnel, IRC, UDP và DNS ngoài phạm vi HTTP được nêu riêng trong [evaluation_protocol.md](../../evaluation_protocol.md); không tạo FN trên đơn vị không tương thích.
