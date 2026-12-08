# KIẾN TRÚC STAGE 3: HYBRID ENTERPRISE SOC & AWS FINOPS ROADMAP (\$150 CREDIT)

**Hệ thống:** Eldreda v3.0 (On-Premises Rust Core) + AWS Serverless Security Lakehouse  
**Ngân sách bảo toàn:** Gói **\$150 AWS Credit** — kiến trúc thiết kế theo chuẩn **Serverless Pay-Per-Query (< \$3–\$5/tháng)**, đảm bảo dư trên **\$140** sau khi hoàn thành toàn bộ Stage 3.  
**Khung chuẩn đối chiếu:** SANS PICERL | Pyramid of Pain | OCSF Telemetry Model | CIS AWS Foundations Benchmark  

---

## 1. Chiến Lược FinOps: Các Công Nghệ AWS Sẽ Dùng & Bẫy Chi Phí Cần Tránh

| Thành phần Kiến trúc | Dịch vụ AWS | Vai trò trong Eldreda Hybrid SOC | Chi phí Dự kiến |
| :--- | :--- | :--- | :--- |
| **1. Quản lý Quyền & Ngân sách** | **AWS IAM + AWS Budgets** | Tạo IAM User phân quyền tối thiểu (*Least Privilege*), bật MFA Root, đặt cảnh báo **\$5 / \$15 / \$30**. | **\$0.00 (Free)** |
| **2. Cold Data Lakehouse** | **Amazon S3 (Standard)** | Lưu trữ file **Apache Parquet Zstd** từ Eldreda Rust theo phân vùng Hive `year=YYYY/month=MM/day=DD/`. | **~\$0.023 / GB / tháng** |
| **3. Schema Catalog & SQL** | **AWS Glue Catalog + Amazon Athena** | Truy vấn SQL Threat Hunting trực tiếp trên file Parquet tại S3 (*Columnar Pruning* quét siêu rẻ). | **~\$5 / 1 TB quét (~cent/lab)** |
| **4. Cloud Audit Telemetry** | **AWS CloudTrail (Management Events)** | Ghi lại mọi hành vi gọi API quản trị (IAM tạo User/Key, tắt S3 Public Block, sửa Security Group). | **\$0.00 (First Trail Free)** |
| **5. Cloud Threat Detection** | **Amazon GuardDuty (30-Day Free Trial)** | Phát hiện bất thường Cloud AI-driven (API gọi từ Tor/C2, dò quét IAM, rò rỉ S3). | **\$0.00 (Free Trial 30 ngày)** |
| **6. Security Posture & Hub** | **AWS Security Hub (30-Day Free Trial)** | Gom chuẩn hóa phát hiện từ GuardDuty + IAM Access Analyzer + CIS AWS về chuẩn **OCSF / ASFF**. | **\$0.00 (Free Trial 30 ngày)** |
| **7. Edge Automation (Tùy chọn)** | **AWS Lambda + EventBridge** | Hàm Python/Rust nhẹ phản ứng sự cố Cloud (tự động gắn tag cô lập hoặc thu hồi key lộ). | **\$0.00 (Free Tier 1M reqs)** |

> [!WARNING]
> **4 "Bẫy Đốt Tiền" Tuyệt Đối CẤM BẬT Trong Giai Đoạn Thực Hành \$150 Credit:**
> - **NAT Gateway:** Tốn cố định ~\$32/tháng/AZ dù không truyền byte nào.
> - **Amazon OpenSearch Service (Elastic Cloud):** Node chạy 24/7 tối thiểu ~\$80–\$120/tháng — thay bằng **S3 + Athena** rẻ hơn 50 lần!
> - **Amazon EKS Control Plane:** Tốn cố định ~\$73/tháng — chúng ta chạy Container trên Docker Desktop cục bộ miễn phí 100%.
> - **EC2 GPU (`g4dn`):** Chạy `qwen2.5:3b` cục bộ trên **RTX 3050 (ổ `D:`)** tốn \$0 thay vì đốt tiền thuê GPU Cloud theo giờ!

---

## 2. Sơ Đồ Kiến Trúc Hybrid Enterprise SOC (On-Premises + AWS Cloud)

```mermaid
flowchart TD
    subgraph OnPrem["On-Premises Enterprise / Lab (Local Docker + RTX 3050)"]
        VLAN10["VLAN 10 DMZ: Nginx Edge WAF + OWASP Juice Shop"]
        VLAN20["VLAN 20 Deception: Cowrie SSH Honeypot"]
        VLAN40["VLAN 40 Endpoints: Windows Sysmon + WinSec 4625 + Suricata 7"]
        Eldreda["Eldreda v3.0 Pure Rust Core (OCSF + YAML Sigma + SOAR + Hybrid RAG + Qwen2.5-3B)"]
        HotCold["Hot SQLite WAL + Cold Apache Parquet Zstd + Prometheus/Grafana"]

        VLAN10 --> Eldreda
        VLAN20 --> Eldreda
        VLAN40 --> Eldreda
        Eldreda -->|"Active Block deny IP"| VLAN10
        Eldreda --> HotCold
    end

    subgraph CloudPlane["AWS Cloud Region ap-southeast-1 (Serverless FinOps < $5/mo)"]
        CT["AWS CloudTrail (IAM, S3, KMS Audit Events)"]
        GD["Amazon GuardDuty (Threat Detection)"]
        SH["AWS Security Hub (ASFF / OCSF Aggregator)"]
        S3["Amazon S3 Lakehouse (year=/month=/day=/*.parquet)"]
        Glue["AWS Glue Data Catalog"]
        Athena["Amazon Athena Serverless SQL (Threat Hunting)"]

        CT -->|"T1098 / T1530 JSON"| Eldreda
        GD --> SH
        SH -->|"Findings Sync"| Eldreda
        S3 --> Glue --> Athena
    end

    HotCold -->|"Batch Sync Parquet Zstd (AWS CLI)"| S3
```

---

## 3. Bản Đồ Đối Chiếu Mô Phỏng Mạng Cisco Packet Tracer (Nếu Vẽ Demo Doanh Nghiệp)

Để liên thông tư duy mạng doanh nghiệp (trả lời câu hỏi thiết kế mạng Cisco Packet Tracer ở đầu chiến dịch), phần On-Premises trong sơ đồ trên ánh xạ 1-1 sang 4 VLAN cô lập trên Switch Layer 3 / Firewall:

| VLAN / Vùng Mạng | Dải IP Giả Lập | Thiết bị Trong Hệ thống Eldreda | Quy tắc Firewall (Zero-Trust) |
| :--- | :--- | :--- | :--- |
| **VLAN 10 (DMZ Web)** | `172.28.0.10–.20` | Edge WAF Nginx (`172.28.0.20`) ➔ OWASP Juice Shop (`172.28.0.10`) | Chỉ mở Port `80/443` vào WAF; cấm DMZ khởi tạo kết nối ngược vào VLAN 30/40. |
| **VLAN 20 (Deception)** | `172.28.0.30` | Cowrie SSH Honeypot (`172.28.0.30:2222`) | Mọi traffic chạm vào lập tức kích hoạt SOAR (`Zero-False-Positive`). |
| **VLAN 30 (SOC Mgmt)** | `172.28.0.40–.70` | **Eldreda Core (`:8002`)**, Shipper, Prometheus (`:9090`), Grafana (`:3000`) | Chỉ nhận luồng log Gzip đẩy vào; cô lập tuyệt đối khỏi Internet ngoài. |
| **VLAN 40 (Endpoints)** | `10.0.1.0/24` | Máy chủ Windows (`WEB-PROD-01`, `DC-CORP-01`) chạy Sysmon & Security Log | Gửi Telemetry một chiều lên VLAN 30 và đồng bộ lạnh lên **AWS S3** qua WAN. |

---

## 4. Roadmap Thực Hành Stage 3 (4 Bài Lab Có Kiểm Soát Chi Phí)

```mermaid
flowchart LR
    L31["Lab 3.1: Local-First Cloud OCSF + YAML Sigma + Athena DDL ($0)"] --> L32["Lab 3.2: AWS IAM Hardening + MFA + Budgets $10 Alert ($0)"]
    L32 --> L33["Lab 3.3: Sync Cold Parquet Zstd -> S3 + Athena Threat Hunting (<$1)"]
    L33 --> L34["Lab 3.4: Live CloudTrail + GuardDuty + Security Hub Portfolio ($0 Trial)"]
```

| Bài Lab | Mục tiêu Thực hành | Công cụ & File Liên quan | Pha SANS PICERL |
| :--- | :--- | :--- | :--- |
| **Lab 3.1 (Đang làm)** | Xây `AwsCloudTrail` OCSF + 2 luật Cloud Sigma (`T1098`, `T1530`) + hàm sinh S3 Hive Partition & Athena DDL bằng Rust (**100% Local, \$0**). | `domain/mod.rs`, `aws_iam_privilege_escalation.yml`, `aws_s3_public_bucket_exposure.yml`, `storage/athena.rs` | Preparation & Identification |
| **Lab 3.2** | Bảo mật tài khoản AWS trước khi đụng hạ tầng: bật MFA Root, tạo IAM User, cài AWS CLI v2, đặt **AWS Budgets Alert \$10**, khóa **S3 Block All Public Access**. | AWS Console + AWS CLI (`aws sts get-caller-identity`) | Preparation |
| **Lab 3.3** | Đẩy dữ liệu **Cold Parquet Zstd** từ Eldreda Rust lên S3 theo phân vùng `year=/month=/day=`, tạo bảng trong Glue/Athena và chạy SQL Threat Hunting. | `aws s3 cp`, Amazon Athena Query Editor | Identification & Lessons Learned |
| **Lab 3.4** | Bật CloudTrail + GuardDuty + Security Hub (30-Day Free Trial), tạo sự kiện mô phỏng an toàn (vd: kiểm tra log IAM/S3), kéo JSON về cho Eldreda bắt dính & chốt báo cáo tổng. | CloudTrail, GuardDuty, Eldreda v3.0 Engine | Containment & Eradication |
