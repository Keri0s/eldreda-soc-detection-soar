# BÁO CÁO KIỂM CHỨNG THỰC NGHIỆM TRÊN DỮ LIỆU THẬT (CASE 04A & 04B)
## Đánh Giá Độ Phủ (`Recall`), Tỷ Lệ Giảm Bão Nhiễu (`Precision / Dedup`) & Hiệu Năng `Eldreda Pure Rust v3.0`

- **Ngày thực hiện:** `2026-12-06` – `2026-12-07`
- **Người thực hiện:** Kerios (SOC Analyst L2 / Detection Engineer)
- **Hệ thống kiểm chứng:** **Eldreda Pure Rust v3.0** (`13` Sigma YAML rules, `PIR-as-Code`, `DashMap` Dedup, Streaming `.tar/.json.gz` ➔ Arrow Parquet Zstd) + **Amazon S3 / Glue / Athena** (`ap-southeast-1`)
- **Kiểm thử tự động Rust:** `67 / 67 cargo test PASS` (`0 warnings`)
- **Ghi chú phiên bản ATT&CK:** Bảng dưới dùng ID cũ, trùng với tên thư mục trong `splunk/attack_data`. Tương đương ATT&CK v20.1: `T1562.001` ➔ `T1685`, `T1070.001` ➔ `T1685.005`, `T1562.007` ➔ `T1686.001`, `T1562.008` ➔ `T1685.002`. Chạy lại `evaluate-ocsf` sau khi đổi tag: số hit của từng rule không đổi, chỉ nhãn kỹ thuật đổi.

---

## 1. Mục Tiêu & Phương Pháp Luận Thực Nghiệm

Các bài lab giả lập (Case 01–03) giúp xây dựng nền tảng điều tra nhưng không bộc lộ hết 2 điểm yếu lớn nhất của luật phát hiện ngoài đời thật: **kẻ tấn công dùng biến thể né tránh (*Evasion ➔ False Negative*)** và **bão cảnh báo từ lỗi `AccessDenied` / hành vi vận hành thật (*Alert Storm ➔ False Positive*)**.

Chiến dịch Case 04 kiểm chứng đồng thời trên **2 tập dữ liệu công khai độc lập**:

| Vòng Kiểm Chứng | Nguồn Dữ Liệu Thật | Quy Mô & Định Dạng | Câu Hỏi Kỹ Thuật Trả Lời |
| :--- | :--- | :--- | :--- |
| **Vòng 4A (Endpoint)** | **`splunk/attack_data`** (GitHub chính chủ hãng Splunk) | `418` sự kiện OCSF bóc tách từ Windows Event XML gốc (`Sysmon` / `Security`) + CloudTrail | Các luật Windows viết ở Case 01–02 có bắt trúng kỹ thuật tấn công *Atomic Red Team* / *AsyncRAT* thật không? (**Đo Recall & Vá Evasion**) |
| **Vòng 4B (Cloud Scale)** | **`flaws.cloud`** (`flaws_cloudtrail_logs.tar`, xác thực `MD5 == 4F0481C6BE700FFC7610DBBF8CEE5578`) | **`1.939.207`** sự kiện AWS CloudTrail thật suốt **3,5 năm** ngoài Internet | Lõi Rust chịu tải triệu dòng ra sao? Bộ luật AWS có bị bão `FP`/`AccessDenied` không? Săn được kỹ thuật Cloud thật nào trên Athena? (**Đo Precision, Scale & Hunting**) |

```mermaid
flowchart LR
    subgraph V4A["Vong 4A: Splunk attack_data (418 su kien Windows XML)"]
        A1["Before Tuning: 7 hits"] -->|"Va 4 chieu Evasion (createdump, notregsvr32, schtasks, reg ETW)"| A2["After Tuning: 31 hits (+342.8% Recall, 0 FP)"]
    end

    subgraph V4B["Vong 4B: flaws.cloud (1.939.207 su kien AWS that)"]
        B1["Streaming .tar -> .json.gz (42k-47k EPS, Dedup 84.96%)"] --> B2["Before Tuning: 41.605 matches"]
        B2 -->|"Them filter_error & filter_readonly"| B3["After Tuning: 465 matches (-98.88% nhieu)"]
        B3 -->|"50.71 MB Parquet Zstd -> S3 + Athena (<1s)"| B4["Phat hien IMDSv1 SSRF (651 IP/1 EC2), 559 Snapshot Clone, Parrot OS"]
    end
```

---

## 2. Kết Quả Vòng 4A: Kiểm Chứng Recall & Vá Lỗ Hổng Evasion (`Splunk attack_data`)

### 2.1. Chỉ Số Tổng Quan (`eldreda evaluate-ocsf`)
* **Tổng sự kiện thật đã quét:** `418` (trộn lẫn tấn công thật cùng hàng trăm tiến trình nền `SplunkUniversalForwarder`, `TiWorker.exe`, `TrustedInstaller.exe`, `taskhostw.exe`).
* **Tốc độ xử lý Pure Rust:** `3.50 ms – 5.53 ms` (`75.529 – 119.394 EPS`).
* **Khử trùng lặp 60s (`DashMap`):** `43.06%` (`180 / 418` sự kiện trùng).
* **Độ phủ bắt trúng (`Recall`):** Tăng từ **`7` hits (Before Tuning) ➔ `31` hits (After Tuning)** — tăng **`+342,8%` (gấp 4,4 lần)**, duy trì **`0 False Positive`** trên toàn bộ tiến trình hệ thống Windows.

### 2.2. Nhật Ký 4 Kỹ Thuật Né Tránh Thật Đã Phát Hiện & Tinh Chỉnh (Rule Tuning v1 ➔ v2)

| Kỹ Thuật MITRE | Mánh Né Tránh Thật Trong `splunk/attack_data` | Lý Do Luật Lab v1 Bị Lọt (`FN`) | Cách Tinh Chỉnh Luật v2 (Đỉnh Pyramid of Pain) | File Luật Đã Sửa |
| :--- | :--- | :--- | :--- | :--- |
| **`T1218.010` + `T1036.003`** | Red Team copy `regsvr32.exe` thành **`C:\Temp\notregsvr32.exe`** rồi gọi `/s /u /i:... scrobj.dll` (*Binary Masquerading*). | Luật v1 ép cứng `Image\|contains: '\regsvr32.exe'`. | Bổ sung khối `selection_behavior_only` bắt thẳng cặp tham số hành vi **`[/-]i:` VÀ `scrobj\.dll`** trên `CommandLine`, bất chấp kẻ tấn công đổi tên `.exe`. | [sysmon_lolbin_lsass_and_squiblydoo.yml](../../data/knowledge/sigma_rules/sysmon_lolbin_lsass_and_squiblydoo.yml) |
| **`T1053.005`** | Mã độc *AsyncRAT* chạy `schtasks.exe /Create /TR` gọi **`wmic`** kèm Alternate Data Stream (`C:\Users\Public\Disk101.ini:...`) và `explorer.exe C:\Users\Public\Weber0.js`. | Luật v1 thiếu `wmic` và các vùng thả payload/script như `\Users\Public\`, `.js`. | Mở rộng Regex sau cờ `[/-]tr` bao phủ `wmic(\.exe)?`, `\Users\Public\`, `\Temp\`, và các đuôi script nguy hiểm (`.js`, `.vbs`, `.hta`, `.ps1`, `.bat`). | [sysmon_lolbin_lsass_and_squiblydoo.yml](../../data/knowledge/sigma_rules/sysmon_lolbin_lsass_and_squiblydoo.yml) |
| **`T1003.001`** | Thay vì `comsvcs.dll`, kẻ tấn công dùng LOLBin ký số của Microsoft đi kèm PowerShell 7: **`createdump.exe -u -f ...\dotnet-lsass.dmp 632`**. | Luật v1 chỉ canh `rundll32.exe` + `comsvcs.dll`. | Bổ sung `selection_createdump` bắt `\createdump.exe` đi kèm cờ full dump đặc trưng (`-u`, `--full`, `-f`, `.dmp`) — không bị nhầm với cờ `-ma` của `procdump` và không phụ thuộc chuỗi chữ `lsass`. | [sysmon_lolbin_lsass_and_squiblydoo.yml](../../data/knowledge/sigma_rules/sysmon_lolbin_lsass_and_squiblydoo.yml) |
| **`T1562.001`** | Thay vì chạy PowerShell `Set-MpPreference` (dễ dính AMSI), kẻ tấn công dùng **`reg.exe add`** đặt `Start = 0` cho khóa ETW **`DefenderAuditLogger`** & **`DefenderApiLogger`**. | Luật v1 chỉ giám sát `powershell.exe`. | Bổ sung `selection_reg` trên `\reg.exe` bắt hành vi `add`/`delete` vào `DefenderAuditLogger`, `DefenderApiLogger` và `Microsoft\Windows Defender` (escape `\\` chuẩn Regex). | [sysmon_defender_ntds_and_logclear.yml](../../data/knowledge/sigma_rules/sysmon_defender_ntds_and_logclear.yml) |

---

## 3. Kết Quả Vòng 4B: Thử Tải Triệu Dòng, Dập Bão Nhiễu & Săn Đột Nhập Trên `flaws.cloud`

### 3.1. Hiệu Năng Thực Tế Của `Eldreda Pure Rust v3.0` (`ingest-cloudtrail-archive`)
* **Dữ liệu đầu vào:** `flaws_cloudtrail_logs.tar` (`~240 MB`, xác thực toàn vẹn `MD5 = 4F0481C6BE700FFC7610DBBF8CEE5578`).
* **Tổng sự kiện đã xử lý streaming trực tiếp từ `.tar` ➔ `.json.gz` (không xả file lẻ ra ổ `D:`):** **`1.939.207` sự kiện**.
* **Thời gian & Thông lượng đầu-cuối (giải nén + parse JSON + Dedup + 13 Sigma + PIR + nén Parquet Zstd):** **`41.28s – 45.93s`** (**`42.218 – 46.973 EPS`**).
* **Tỷ lệ khử bão trùng lặp thực tế (`DashMap` 60s):** **`84.96%`** (`1.647.638 / 1.939.207` sự kiện trùng lặp ngoài Internet bị loại bỏ).
* **Đầu ra Cold Lakehouse:** **`85` tệp Parquet Zstd (`50.71 MB` tổng cộng cho toàn bộ 3,5 năm dữ liệu)**.

### 3.2. So Sánh Before Tuning vs. After Tuning Trên `1.939.207` Sự Kiện AWS Thật

| Luật Sigma AWS | Before Tuning (`v1`) | Nguyên Nhân Gây Bão Nhiễu Ngoài Đời Thật | Thay Đổi Tuning (`v2`) | After Tuning (`v2`) |
| :--- | ---: | :--- | :--- | ---: |
| **[`T1496`] EC2 GPU Cryptojacking** | `30.388` (`0` thành công, `30.388` lỗi) | Bot đào coin (`5.205.62.253`) spam `RunInstances` liên tục ở `ap-northeast-2` nhưng đều bị chặn bởi `Client.InstanceLimitExceeded`. | Thêm `filter_error` (`errorCode\|re: '.+'`) + `and not filter_error`. | **`0`** *(chỉ nổ còi khi thuê GPU thành công)* |
| **[`T1098`] IAM Privesc / Root** | `11.070` (`10.009` thành công, `1.061` lỗi) | Chủ tài khoản (`255.253.125.115`) mở Web Console bằng `Root`, sinh hàng ngàn lệnh đọc thụ động (`List*`, `Get*`, `Describe*`). | Thêm `filter_error` + `filter_readonly` (`^(Get\|List\|Describe\|Head\|Lookup\|Check)`). | **`461`** (`ERROR_CODE=0`, giảm `95,8%`) |
| **[`T1530`] S3 Public Exposure** | `172` (`27` thành công, `145` lỗi) | `145` lần người ngoài gọi bừa `PutBucketAcl` / `PutBucketPolicy` bị `AccessDenied`. | Thêm `filter_error` + `and not filter_error`. | **`27`** (`ERROR_CODE=0`, giảm `84,3%`) |
| **[`T1562.007`] SG `0.0.0.0/0`** | `1` (`1` thành công) | Chính xác, không nhiễu. | Giữ nguyên. | **`1`** |
| **[`T1562.008`] CloudTrail Tampering** | `4` (`1` thành công, `3` lỗi) | Kẻ tấn công ngoài (`9.95.19.14`, `2.251.2.5`) cố gọi `UpdateTrail` / `StopLogging` bị `AccessDenied`. | **Chủ đích giữ nguyên không lọc lỗi** (mọi nỗ lực tắt CloudTrail đều đáng báo động!). | **`4`** |
| **TỔNG CỘNG (`Raw Sigma Matches`)** | **`41.605` sự kiện** | *(28 sự kiện cuối cùng khớp đồng thời cả `T1098` & `T1530`)* | **Giảm `98,88%` tổng bão cảnh báo** | **`465` sự kiện** |

### 3.3. Các Phát Hiện Threat Hunting Bằng Amazon Athena SQL (`ap-southeast-1`)
* **Hiệu năng truy vấn Serverless FinOps:**
  * Quét toàn bộ **`1,94 triệu` dòng** `eldreda_soc.flaws_cloudtrail_raw`: **`947 ms`**, dung lượng quét **`55.48 MB`** (chi phí **~\$0.00027/truy vấn**).
  * Quét 3,5 năm cảnh báo sau tune trên `eldreda_soc.flaws_verdicts`: **`575 ms`**, dung lượng quét **`18.34 KB`** (gần như **\$0.00**).
* **4 Dấu vết tấn công thật săn được trực tiếp trên Athena:**
  1. **Làn sóng bot đào tiền ảo khổng lồ (`~68%` toàn tập dữ liệu):** **`1.318.969`** lượt gọi `ec2:RunInstances` thất bại (`778.751` `Client.RequestLimitExceeded`, `336.397` `Client.UnauthorizedOperation`, `101.226` `Client.Unsupported`, `59.323` `Server.InsufficientInstanceCapacity`, `43.272` `Client.InstanceLimitExceeded`).
  2. **Đánh cắp khóa EC2 Metadata qua SSRF (`IMDSv1` — `T1552.005`, tương tự vụ *Capital One*):**
     * Trong khi Role vận hành hợp lệ chỉ gắn với 1–2 IP cố định (`SecurityMonkey/secmonkey`: `12.354` lượt từ **`2` IP**; `AWSServiceRoleForCloudTrail`: **`1` IP**), thì Role của **duy nhất 1 máy chủ EC2** (`arn:aws:sts::811596193553:assumed-role/flaws/i-aa2d3b42e5c6e801a`) bị gọi `17.208` lần từ **`651` địa chỉ IP khác nhau** (+ `111` IP dưới `aws:ec2-instance/i-aa2d3b42e5c6e801a`).
     * *Biện pháp khắc phục triệt để:* Bắt buộc nâng cấp toàn bộ EC2 lên **IMDSv2** (yêu cầu HTTP `PUT` session token).
  3. **Rút ruột ổ cứng qua EBS Snapshot công khai (`T1530`):** Phát hiện **`559`** sự kiện `ec2:SharedSnapshotVolumeCreated` thành công — kẻ tấn công nhân bản snapshot công khai sang tài khoản riêng để gắn ổ đĩa đọc trộm mật khẩu.
  4. **Dấu vân tay hệ điều hành tấn công trên User-Agent:** Phát hiện **`982`** lượt gọi `lambda:ListFunctions202224` thành công từ **Parrot Security OS** (`ua=Boto3/1.9.86 Python/3.7.3 Linux/5.1.0-parrot1-3t-amd64`), cùng hàng loạt lượt `ec2:CreateVolume` từ máy Mac (`Darwin`) và Linux dùng `aws-cli`.

---

## 4. Tóm Tắt Bỏ Túi (Đọc 30 Giây Trước Khi Vào Phòng Phỏng Vấn)
1. **Khi bị hỏi *"Em đã test trên dữ liệu thật chưa?"*:** Trả lời ngay 2 con số **Before / After**: trên `splunk/attack_data` tăng Recall từ **`7 ➔ 31` hits (+342,8%, `0 FP`)** nhờ vá 4 kỹ thuật né tránh thật; trên `flaws.cloud` (**`1,94 triệu` sự kiện AWS thật**) cắt giảm bão cảnh báo từ **`41.605 ➔ 465` (-98,88%)** nhờ lọc `errorCode` và API chỉ đọc của `Root`.
2. **Khi bị hỏi *"Làm sao xử lý `461` cảnh báo `Root` còn lại?"*:** Kết hợp **2 tầng**: khóa `Root` bằng Hardware MFA (`FIDO2`) + SCP cấm dùng hàng ngày, đồng thời tách luật cảnh báo thành `CRITICAL` (IP ngoài văn phòng / không MFA / thao tác phá hủy) và `LOW/INFO` (ghi kiểm toán khi thao tác từ Bastion công ty có MFA — không bao giờ whitelist mù 100%).
3. **Khi bị hỏi *"Làm sao phát hiện SSRF đánh cắp EC2 Role (`IMDSv1`)?"*:** Dùng SQL `GROUP BY user_identity_arn` với `COUNT(DISTINCT source_ip_address)` trên `user_type = 'AssumedRole'` — một máy EC2 (`i-...`) có tới `651` IP ngoài gọi API là bằng chứng chắc chắn 100% bị lộ khóa tạm thời!
