# KIẾN TRÚC STAGE 2: LIVE PURPLE TEAM DOCKER RANGE & SOAR ACTIVE CONTAINMENT

**Hệ thống:** Eldreda v3.0 (Pure Rust Core) + Docker Purple Team Range  
**Phạm vi an toàn:** 100% cô lập trong Docker Bridge Network nội bộ (`eldreda_purple_net`), chỉ bind cổng quản trị trên `127.0.0.1`, tuyệt đối không chạy công cụ tấn công hay mã độc trực tiếp trên Windows Host. Mọi dữ liệu và container volume giữ nguyên trên ổ `D:`.  
**Khung chuẩn đối chiếu:** SANS PICERL (Containment Tự Động) | Pyramid of Pain | Cyber Kill Chain | OCSF Multi-Source Telemetry

---

## 1. Sơ Đồ Kiến Trúc Live Purple Team Range

```mermaid
flowchart TD
    subgraph RedZone["Red Team Container - Kali or Pentest CLI (Isolated Docker Network)"]
        Attacker["Pentest Tools (sqlmap, curl, hydra, nuclei)"]
    end

    subgraph DMZ["DMZ & Honeypot Deception Plane"]
        WAF["Edge WAF - Nginx Reverse Proxy (Include waf_blocklist.conf)"]
        JuiceShop["Target App - OWASP Juice Shop"]
        Cowrie["SSH/Telnet Honeypot - Cowrie (Deception Zero-FP)"]
        Suricata["Suricata 7.0 IDS/IPS Sensor"]
    end

    subgraph Shipper["Edge Telemetry Forwarder"]
        FB["Fluent Bit (Gzip JSON Stream)"]
    end

    subgraph EldredaCore["Eldreda v3.0 Pure Rust Single Binary (14.49 MB)"]
        OCSF["OCSF Normalizer (Suricata + Sysmon + WinSec + Cowrie + WAF)"]
        Dedup["DashMap Dedup + BinaryHeap PriorityQueue"]
        Sigma["Data-Driven YAML Sigma Engine (RegexSet)"]
        SOAR["SOAR Active Containment (TTL Blocklist + Anti-Self-DoS)"]
        AI["Two-Tier Neuro-Symbolic + Ollama RTX 3050"]
        Store["Hot SQLite WAL + Cold Parquet Zstd + Prometheus /metrics"]

        OCSF --> Dedup --> Sigma --> SOAR
        Sigma --> AI
        AI --> Store
    end

    Attacker -->|"HTTP Port 8088"| WAF
    Attacker -->|"SSH Port 2222"| Cowrie
    WAF --> JuiceShop
    WAF -.->|"Traffic Copy or Logs"| Suricata
    WAF --> FB
    Cowrie --> FB
    Suricata --> FB
    FB -->|"POST /api/v1/ingest (Gzip)"| OCSF
    SOAR -->|"Atomic Write deny IP + TTL"| WAF
    Store -->|"Scrape every 5s"| Grafana["Prometheus + Grafana Live Dashboard"]
```

---

## 2. Luồng Phản Ứng Tự Động SOAR (Active Containment Sequence)

```mermaid
sequenceDiagram
    autonumber
    participant Red as Red Team Attacker (172.28.0.99)
    participant WAF as Nginx Edge WAF
    participant Cowrie as Cowrie Honeypot
    participant Eldreda as Eldreda v3.0 Rust Engine
    participant Block as data/waf_blocklist.conf

    Red->>Cowrie: Brute-force SSH / Chạy lệnh "wget malware.sh"
    Cowrie->>Eldreda: Gửi log CowrieHoneypot tới /api/v1/ingest
    Eldreda->>Eldreda: Khớp cowrie_honeypot_intrusion.yml (T1110 / T1059.004)
    Eldreda->>Eldreda: Kiểm tra Anti-Self-DoS (Không phải Loopback, không phải Scanner nội bộ)
    Eldreda->>Block: Ghi "deny 172.28.0.99;" kèm TTL 900 giây
    Eldreda-->>WAF: Nạp danh sách chặn mới (Nginx reload / deny rule)
    Red->>WAF: Thử quét lỗ hổng Web trên OWASP Juice Shop
    WAF-->>Red: HTTP 403 Forbidden (Bị chặn ngay tại Edge!)
```

---

## 3. Lộ Trình 4 Hands-on Labs (Stage 2)

| Bài Lab | Trọng tâm Kỹ thuật | Pha SANS PICERL | Trạng thái |
| :--- | :--- | :--- | :--- |
| **Lab 2.1** | Mở rộng OCSF (`CowrieHoneypot`, `WafNginxEvent`), thêm 2 Sigma YAML động, xây module SOAR Active Containment chống Self-DoS + TTL | Preparation & Containment | **Đang thực hiện** |
| **Lab 2.2** | Dựng `compose.purple.yml` chạy Nginx WAF + OWASP Juice Shop + Cowrie Honeypot + Eldreda Rust Binary trong mạng Docker cô lập | Preparation | Chờ Lab 2.1 |
| **Lab 2.3** | Thực chiến Purple Team: Bắn SQLi/XSS/SSH Brute-Force thật vào Honeypot & Juice Shop, kiểm chứng WAF tự chặn 403 | Identification & Containment | Chờ Lab 2.2 |
| **Lab 2.4** | Tổng hợp bằng chứng End-to-End (SQLite HITL, Parquet Lakehouse, Grafana Dashboard nhảy số thật & Lessons Learned) | Eradication & Lessons Learned | Chờ Lab 2.3 |
