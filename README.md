# Malware Network Communication Analysis & Threat Detection

Điều tra traffic mạng từ PCAP của máy nghi nhiễm malware, tái dựng hành vi C2/beaconing/download/DoS, xây dựng detection rules, kiểm chứng packet và tổng hợp threat intelligence.

---

## Dataset

**CTU-13** - Stratosphere Laboratory, Czech Technical University  
→ https://www.stratosphereips.org/datasets-ctu13

| Scenario | Botnet / Family | Capture | Vai trò |
|----------|-----------------|---------|---------|
| Scenario 1 (`S01`) | Neris | `CTU-Malware-Capture-Botnet-42` | Primary |
| Scenario 4 (`S04`) | Rbot | `CTU-Malware-Capture-Botnet-45` | Secondary |
| Scenario 13 (`S13`) | Botnet-54 *(malware family chưa xác nhận)* | `CTU-Malware-Capture-Botnet-54` | Secondary |

> Nguồn chuẩn về metadata và SHA-256: [`configs/scenarios.json`](configs/scenarios.json) và [`datasets/dataset_manifest.csv`](datasets/dataset_manifest.csv). Thư mục `scenario-13-virut` là tên lịch sử để ổn định đường dẫn, không phải kết luận họ malware.

---

## Nhân sự

| Thành viên | Vai trò |
|-----------|---------|
| Thương | Network Forensics Analyst |
| Thi | Malware Communication Analyst |
| Quý | Traffic Analytics Engineer |
| Lâm | Threat Intelligence & Integration Analyst |

---

## Cấu trúc

```
NT140/
├── analysis/
│   └── network-forensics/      # Forensics S01/S04/S13, cross-scenario & packet validation
├── configs/
│   ├── comm_graph_roles.json
│   ├── evidence_map.json
│   ├── scenarios.json          # Cấu hình scenario chính thức (S01, S04, S13)
│   └── week3_http_experimental.json
├── datasets/
│   ├── dataset_manifest.csv
│   ├── scenario-01-neris/
│   ├── scenario-04-rbot/
│   └── scenario-13-virut/
├── docs/
│   └── evidence_standards.md
├── evidence/                   # Findings & ảnh bằng chứng Wireshark/TShark
├── reports/
│   ├── week1/
│   ├── week2/
│   └── week3/
├── scripts/                    # Forensics, packet validation & review scripts
├── src/
│   ├── analysis/
│   ├── detection/
│   └── evaluation/
├── tests/
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

---

## Setup

```bash
git clone <repo-url>
cd NT140

python -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env
# Điền giá trị trong .env
```

---

## Quy tắc làm việc

- Không push thẳng lên `main` - mọi thay đổi qua Pull Request
- Không commit file `.env`, PCAP, binetflow, `reports/**/generated/`
- Finding ID format: `FND-NNN` · Evidence ID: `EVD-NNN` · IOC ID: `IOC-NNN`
- Xem [`docs/evidence_standards.md`](docs/evidence_standards.md)

---

## License

MIT · Xem [LICENSE](LICENSE)  
Dataset: Garcia et al., *"An empirical comparison of botnet detection methods"*, 2014
