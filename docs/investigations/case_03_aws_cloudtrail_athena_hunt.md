# CASE 03: AWS CLOUDTRAIL THREAT HUNTING, PRIVILEGE ESCALATION & CRYPTOJACKING

- **Ngày điều tra:** 2026-12-05
    
- **Người phân tích:** Kerios (SOC Analyst L2 / Detection Engineer)
    
- **Nguồn Telemetry:** AWS CloudTrail (Parquet + Zstd trên Amazon S3), Amazon Athena SQL, Eldreda Sidecar
    
- **Mức độ nghiêm trọng cuối cùng:** `P0Critical`
    

> **Ghi chú phiên bản ATT&CK:** Báo cáo dùng ID cũ. Trong ATT&CK v20.1, MITRE thu hồi (revoke) các ID dưới đây và chuyển sang tactic mới *Defense Impairment* (`TA0112`):
> - `T1562.008` Disable or Modify Cloud Logs ➔ `T1685.002` Disable or Modify Cloud Log
> - `T1562.007` Disable or Modify Cloud Firewall ➔ `T1686.001` Cloud Firewall
>
> Sigma rules `aws_cloudtrail_disable_logging.yml`, `aws_ec2_security_group_open_world.yml` và `PIR-002` trong `configs/pirs.yml` đã dùng ID mới. Phát lại `cloudtrail_telemetry.jsonl` sau khi đổi: vẫn `6` hit, `0` thay đổi về priority/verdict trên `1812` sự kiện.

## 1. Tóm Tắt Điều Hành (Executive Summary)

Trong ca giám sát ngày 04/12/2026 trên môi trường AWS, hệ thống Eldreda phát hiện 3 cảnh báo ban đầu (`AttachUserPolicy`, `CreateAccessKey`, `DeleteBucketPublicAccessBlock`) nhắm vào tài khoản dịch vụ **`svc-ci-deployer`**. Quá trình truy vết sâu bằng Amazon Athena SQL (chỉ quét `0.13 KB` dữ liệu trong `403 ms` nhờ định dạng Parquet nén Zstd) cho thấy khóa truy cập (Access Key) của `svc-ci-deployer` (vốn chỉ chạy hợp lệ từ IP nội bộ `10.20.9.10`) đã bị kẻ tấn công từ IP ngoại biên **`198.51.100.214`** chiếm đoạt. Đối tượng đã tự leo thang lên quyền **`AdministratorAccess`**, tạo khóa dự phòng, tắt CloudTrail cục bộ (`ap-southeast-1-app-trail`), mở toang cổng SSH `22` ra toàn cầu (`0.0.0.0/0`), đánh cắp tệp dữ liệu định danh công dân **`vn_ekyc_citizens_2026.parquet`** và nhảy sang vùng **`us-east-1`** để khởi tạo trái phép 4 máy chủ GPU **`g5.12xlarge`** đào tiền ảo.

## 2. Dòng Thời Gian Tấn Công (Attack Timeline — UTC ngày `2026-12-04`)

| Thời gian (UTC) | Region / Nguồn IP | Tài khoản (IAM) | Hành vi Quan sát được trong CloudTrail | Kỹ thuật MITRE ATT&CK | Pha Cyber Kill Chain |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `04:05:10Z – 04:05:14Z` | `ap-southeast-1` / `10.20.9.10` | `svc-ci-deployer` | Hoạt động triển khai CI/CD hợp lệ (`ecr:GetAuthorizationToken`, `ecs:UpdateService`) từ IP runner nội bộ chính chủ (Baseline). | *(Hợp lệ)* | — |
| `04:32:10Z – 04:35:45Z` | `ap-southeast-1` / `52.74.210.15` | `terraform-cicd` | `DescribeStacks`, `UpdateFunctionCode`, mở cổng `443` cho dải mạng nội bộ `10.20.0.0/16` và tạo 1 EC2 `t3.medium` khớp phiếu bảo trì **`CHG-2026-910`**. | *(Hợp lệ / 0 FP)* | — |
| `04:52:41Z` | `ap-southeast-1` / `113.161.72.44` | `dev_khoa` | Gặp **1 lỗi đơn lẻ** `AccessDenied` khi gọi `iam:GetAccountSummary` từ VPN văn phòng rồi dừng (nhiễu vô hại). | *(Hợp lệ / 0 FP)* | — |
| `05:11:04Z – 05:11:48Z` | `ap-southeast-1` / `198.51.100.214` | `svc-ci-deployer` | **Bước 1:** Gọi `sts:GetCallerIdentity` (`05:11:04Z`), dò quét quyền IAM/KMS/RDS/Secrets phát sinh chùm 6 lỗi `AccessDenied` (`05:11:12Z–05:11:30Z`), sau đó gọi `ListAttachedUserPolicies` (`05:11:41Z`) và `ListAllMyBuckets` (`05:11:48Z`). | `T1087.004`, `T1580` | Reconnaissance / Discovery |
| `05:13:15Z – 05:13:29Z` | `ap-southeast-1` / `198.51.100.214` | `svc-ci-deployer` | **Bước 2:** Lợi dụng cấu hình thừa quyền IAM, tự gán **`AdministratorAccess`** (`AttachUserPolicy` lúc `05:13:15Z`) và tạo khóa phụ (`CreateAccessKey` lúc `05:13:29Z`) để duy trì truy cập. | `T1098`, `T1098.001` | Privilege Escalation & Persistence |
| `05:14:40Z` | `ap-southeast-1` / `198.51.100.214` | `svc-ci-deployer` | **Bước 3:** Gọi `StopLogging` trên trail cục bộ `ap-southeast-1-app-trail` nhằm xóa dấu vết kiểm toán. | `T1562.008` | Defense Evasion |
| `05:15:52Z` | `ap-southeast-1` / `198.51.100.214` | `svc-ci-deployer` | **Bước 4:** Gọi `AuthorizeSecurityGroupIngress` trên `sg-0prod9988db` mở toang cổng SSH **`22`** ra toàn bộ Internet (`0.0.0.0/0`). | `T1562.007` | Defense Evasion |
| `05:17:08Z – 05:17:44Z` | `ap-southeast-1` / `198.51.100.214` | `svc-ci-deployer` | **Bước 5:** Gỡ bỏ lớp bảo vệ công khai S3 (`DeleteBucketPublicAccessBlock` lúc `05:17:08Z` trên `corp-fin-customer-kyc-prod`) và tải xuống tệp dữ liệu công dân **`exports/vn_ekyc_citizens_2026.parquet`** (`GetObject` lúc `05:17:44Z`). | `T1530` | Collection & Exfiltration |
| `05:19:33Z` | **`us-east-1`** / `198.51.100.214` | `svc-ci-deployer` | **Bước 6:** Nhảy vùng địa lý sang `us-east-1` (tránh giám sát tại Singapore) để khởi tạo 4 máy chủ GPU **`g5.12xlarge`** (`RunInstances`). | `T1496` | Actions on Objectives (Impact / Resource Hijacking) |

## 3. Bằng Chứng Log Trọng Yếu & Phân Tích Chuyên Sâu (Analyst Deep-Dive)

### Truy vấn Amazon Athena SQL đã sử dụng

1. **Thống kê chùm lỗi `AccessDenied` để phân biệt nhiễu (`dev_khoa`) và kẻ tấn công (`svc-ci-deployer`):**
    
    ```sql
    SELECT user_identity_arn, source_ip_address, error_code, COUNT(*) AS total
    FROM eldreda_soc.cloudtrail_raw
    WHERE year = '2026' AND month = '12' AND day = '04'
      AND error_code IS NOT NULL
    GROUP BY user_identity_arn, source_ip_address, error_code
    ORDER BY total DESC;
    ```
    
2. **Kiểm chứng phiếu thay đổi hợp lệ `CHG-2026-910` (`terraform-cicd`):**
    
    ```sql
    SELECT event_time, source_ip_address, event_source, event_name, request_parameters
    FROM eldreda_soc.cloudtrail_raw
    WHERE year = '2026' AND month = '12' AND day = '04'
      AND user_identity_arn LIKE '%terraform-cicd%'
    ORDER BY event_time ASC;
    ```
    
3. **Truy vết trọn vẹn chuỗi hành vi của `svc-ci-deployer`:**
    
    ```sql
    SELECT event_time, aws_region, source_ip_address, event_source, event_name, error_code, request_parameters
    FROM eldreda_soc.cloudtrail_raw
    WHERE year = '2026' AND month = '12' AND day = '04'
      AND user_identity_arn LIKE '%svc-ci-deployer%'
    ORDER BY event_time ASC;
    ```
    
4. **Phát hiện bất thường nhảy vùng địa lý (Region Hopping):**
    
    ```sql
    SELECT aws_region, COUNT(*) AS total
    FROM eldreda_soc.cloudtrail_raw
    WHERE year = '2026' AND month = '12' AND day = '04'
    GROUP BY aws_region;
    ```
    

### Phân tích chuyên sâu (Analyst Deep-Dive)

- **Vì sao đã `StopLogging` nhưng SOC vẫn thấy toàn bộ log phía sau?** Kẻ tấn công chỉ tắt được trail cục bộ **`ap-southeast-1-app-trail`**. Trong kiến trúc AWS Organizations chuẩn doanh nghiệp, hệ thống luôn duy trì một **Organization Multi-Region Trail** được quản lý từ tài khoản tổng (_Management Account_). Ngay cả khi chiếm được `AdministratorAccess` ở tài khoản con (_Member Account_), kẻ tấn công vẫn không có quyền dừng trail cấp tổ chức này; nhờ đó mọi hành vi mở cổng 22, rút tệp eKYC và nhảy vùng `us-east-1` đều bị ghi nhận đầy đủ.
    
- **Phân biệt True Positive vs. Hoạt động quản trị hợp lệ:**
    
    - `svc-ci-deployer` đột ngột chuyển từ IP nội bộ `10.20.9.10` sang IP ngoại biên `198.51.100.214`, tự gán `AdministratorAccess` rồi tắt log và nhảy sang `us-east-1` thuê GPU.
        
    - `terraform-cicd` (IP `52.74.210.15`) chỉ mở cổng `443` cho dải nội bộ `10.20.0.0/16` và tạo `t3.medium`, khớp 100% với phiếu thay đổi `CHG-2026-910`.
        

## 4. Detection Engineering & Phản Ứng Qua Eldreda Sidecar

- **Bổ sung 3 luật Sigma đơn nhiệm (`data/knowledge/sigma_rules/`):**
    
    1. [aws_cloudtrail_disable_logging.yml](../../data/knowledge/sigma_rules/aws_cloudtrail_disable_logging.yml) (`T1562.008`, `level: critical`): Bắt `StopLogging`, `DeleteTrail`, `UpdateTrail` từ `cloudtrail.amazonaws.com` (bỏ qua lệnh đọc `DescribeTrails`).
        
    2. [aws_ec2_security_group_open_world.yml](../../data/knowledge/sigma_rules/aws_ec2_security_group_open_world.yml) (`T1562.007`, `level: high`): Bắt `AuthorizeSecurityGroupIngress` có `requestParameters|contains` là `0.0.0.0/0` hoặc `::/0`. Không whitelist theo tên user, tự động bỏ qua dải nội bộ `10.20.0.0/16` của `terraform-cicd`.
        
    3. [aws_ec2_gpu_cryptojacking_runinstances.yml](../../data/knowledge/sigma_rules/aws_ec2_gpu_cryptojacking_runinstances.yml) (`T1496`, `level: high`): Bắt `RunInstances` với biểu thức chính quy `\b(g5|g4dn|p3|p4[a-z]*)\.[a-z0-9]+` nhắm vào các họ máy GPU đào coin, tự động bỏ qua `t3.medium` của `terraform-cicd`.
        
- **Đồng bộ PIR-as-Code ([configs/pirs.yml](../../configs/pirs.yml)):** Bổ sung `T1562.007` và `T1496` vào **`PIR-002`**, kích hoạt cơ chế **Monotonic Elevation** tự động nâng các cảnh báo EC2 từ `HIGH` lên thẳng **`CRITICAL` (`P0Critical`)**.
    
- **Kết quả kiểm chứng toàn chuỗi:**
    
    - `cargo test` vượt qua toàn bộ 65 unit tests.
        
    - Xuất lại Parquet Zstd và đồng bộ lên S3 (`eldreda-soc-lakehouse-demo`), truy vấn lại bảng `audit_verdicts` trên Athena (đã tắt _Reuse query results_): **6/6 cảnh báo `CRITICAL`**, **0 False Positive** trên `terraform-cicd` (`CHG-2026-910`), chi phí quét chỉ **`0.14 KB`** trong **`406 ms`**.
        

## 5. Kế Hoạch Ứng Cứu Sự Cố (SANS PICERL) & Tuân Thủ Pháp Lý

- **Ngăn chặn & Tiêu diệt (Containment & Eradication — SANS PICERL):**
    
    1. **Thu hồi danh tính (IAM):** Vô hiệu hóa và xóa ngay toàn bộ Access Key của `svc-ci-deployer` (bao gồm cả khóa cũ bị lộ lẫn khóa phụ vừa bị kẻ tấn công tạo mới); gỡ bỏ chính sách `AdministratorAccess` bị gán trái phép và rà soát lại quyền tối thiểu (_Least Privilege_).
        
    2. **Khóa mạng (Network):** Thu hồi ngay rule ingress mở cổng SSH `22` cho `0.0.0.0/0` trên Security Group bị ảnh hưởng.
        
    3. **Dừng tài nguyên & Bảo vệ dữ liệu:** Chấm dứt (_Terminate_) 4 máy chủ GPU `g5.12xlarge` tại vùng `us-east-1` để chặn thiệt hại chi phí; bật lại _S3 Block Public Access_ cho bucket chứa dữ liệu tài chính/eKYC và bật lại trail cục bộ `ap-southeast-1-app-trail`.
        
- **Nghĩa vụ pháp lý (Nghị định 13/2023/NĐ-CP về Bảo vệ Dữ liệu Cá nhân):** Do tệp **`vn_ekyc_citizens_2026.parquet`** (chứa dữ liệu cá nhân/định danh công dân) đã bị trích xuất trái phép, tổ chức bắt buộc phải lập biên bản đánh giá tác động và **thông báo vi phạm quy định bảo vệ dữ liệu cá nhân tới Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05 — Bộ Công an) trong vòng 72 giờ** kể từ khi phát hiện sự cố.
    

## 6. Bài Học Tự Đúc Kết (Active Recall)

1. **Sức mạnh của Cloud Security Lakehouse (Parquet + Zstd + Athena):** Chuyển đổi log JSON thô (~1 MB) sang định dạng cột Parquet nén Zstd kèm phân vùng theo `year/month/day` giúp giảm dung lượng quét xuống mức `0.13 – 0.14 KB` và thời gian phản hồi dưới `0.5 giây`, tối ưu hóa tối đa chi phí Threat Hunting trên AWS.
    
2. **Kỷ luật SQL trên Athena/Presto:** Luôn khai báo rõ mệnh đề `FROM <database>.<table>` và tuân thủ chuẩn ANSI SQL cho `GROUP BY` (mọi cột không nằm trong hàm tổng hợp như `COUNT(*)` ở `SELECT` đều phải có mặt đầy đủ trong `GROUP BY`).
    
3. **Phòng thủ theo chiều sâu trên AWS (Defense-in-Depth):** Organization Multi-Region Trail từ Management Account là "hộp đen" sống còn giúp SOC không bị mù khi kẻ tấn công tắt trail cục bộ hoặc nhảy sang Region lạ (`us-east-1`) để đào tiền ảo.
    
4. **Thiết kế luật Detection sắc nét & chống False Positive:** Tách luật đơn nhiệm theo từng kỹ thuật MITRE ATT&CK giúp dữ liệu truy vấn trên SIEM/Athena minh bạch; đồng thời lọc chặt theo hành vi độc hại (`0.0.0.0/0`, họ GPU `g5./g4dn./p3./p4.`) thay vì whitelist mù theo tên tài khoản `terraform-cicd` để không tạo lỗ hổng nếu chính tài khoản CI/CD bị chiếm đoạt.