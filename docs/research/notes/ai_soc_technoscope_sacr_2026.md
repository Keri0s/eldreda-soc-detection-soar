# Ghi Chú Nghiên Cứu: The AI SOC Technoscope Series — The AI SOC Market (2026)

- **Ngày thu thập:** 2026-11-30
- **Nguồn:** [The AI SOC Technoscope Series: The AI SOC Market, 2026 (Palo Alto Networks / SACR)](https://www.paloaltonetworks.com/resources/research/the-ai-soc-technoscope-series-the-ai-soc-market) — *Báo cáo Part 2 của Software Analyst Cyber Research (SACR), nối tiếp Part 1: Building the Trusted SOC.*
- **Đối chiếu khung chuẩn:** SANS PICERL (Pha 3 Containment, Pha 5 Recovery, Pha 6 Lessons Learned) | Pyramid of Pain | Cyber Kill Chain | Trusted Security Response Operations (TSRO) | OWASP LLM08 (Excessive Agency)

---

## 1. Luận điểm cốt lõi (2026)

1. **Triage và tóm tắt cảnh báo đã phổ thông hóa (Commoditized):** Đa số nền tảng AI SOC năm 2026 đều có thể đọc log, làm giàu CTI và viết tóm tắt sự cố.
2. **Chiến trường mới là đóng "Action Gap" (Khoảng trống Hành động):** Khoảng cách vận hành giữa *"hệ thống biết chắc chắn có tấn công"* và *"tổ chức dám tin tưởng để phần mềm tự thực thi phản ứng làm thay đổi trạng thái hạ tầng (state-changing response)"*.
3. **Mô hình Trusted Security Response Operations (TSRO):** Không giao toàn quyền theo kiểu "all-or-nothing" cho AI. Thay vào đó, quyền phản ứng được xem là **đặc quyền được ủy thác có giới hạn**, chỉ kích hoạt khi có đủ bằng chứng, chính sách biên rõ ràng và cơ chế kiểm chứng kết quả sau thực thi.

---

## 2. Khung đánh giá SACR 2026

SACR đánh giá 18 nền tảng AI SOC dựa trên **2 trục chính** qua **3 môi trường vận hành**:

- **2 trục đánh giá:**
  1. **Architectural Alignment:** Mức độ liên kết xuyên suốt từ thu thập telemetry, phát hiện đa tầng, điều tra theo vụ việc, gom bằng chứng, ra quyết định có giới hạn quyền, thực thi phản ứng, kiểm chứng kết quả và vòng lặp cải tiến.
  2. **Production Delivery:** Độ ổn định, an toàn và khả năng chạy thật dưới áp lực vận hành doanh nghiệp (không dừng ở bản POC).
- **3 môi trường vận hành:**
  1. *Regulated SIEM-Centric Enterprise* (tuân thủ nghiêm, thay đổi hạ tầng chặt chẽ).
  2. *Hybrid Mid-Market* (đội ngũ tinh gọn, đa công cụ).
  3. *Cloud-Native Data Lake* (lưu lượng telemetry phân tán khối lượng lớn).

---

## 3. Ba trụ cột kỹ thuật áp dụng được cho Eldreda

1. **Bounded Authority (Thẩm quyền Có giới hạn):**
   - Không để AI/SOAR tự bắn lệnh chặn mù quáng chỉ dựa trên 1 nhãn `CRITICAL`.
   - Tách 3 mức quyền điều khiển bởi **Deterministic Policy Engine** (code/YAML tất định, không giao cho LLM tự cấp quyền cho chính mình):
     - `RECOMMEND`: Chỉ đề xuất hành động (khi mới có IOC tầng đáy Pyramid of Pain như IP đơn lẻ).
     - `PREPARE_HITL`: Chuẩn bị sẵn payload chặn ở trạng thái chờ Analyst duyệt (khi chạm dải IP nhạy cảm, NAT, hoặc tài sản quan trọng theo Kùzu Graph).
     - `AUTO_EXECUTE` (kèm **TTL tự hết hạn**): Chỉ tự động chặn khi thỏa mãn ngưỡng bằng chứng đa tầng và ngoài danh sách Protected Assets.
2. **Evidence Continuity (Tính liên tục của Bằng chứng):**
   - Dùng tập bằng chứng kiểm chứng được (Correlator Kill Chain, Sigma match, CTI còn TTL, Blast Radius) làm **Evidence Gate** bắt buộc để mở khóa quyền hành động, đồng thời lưu vết lại ai/luật nào đã cấp quyền đó.
3. **Outcome Verification & Rollback (Kiểm chứng Kết quả & Hoàn tác):**
   - Sau khi thực thi hành động chặn, phải kiểm tra lại trạng thái thực tế trên Firewall/WAF (Verify).
   - Khi Analyst thao tác `analyst_override = FALSE_POSITIVE` trên kênh HITL, hệ thống phải tự động gỡ rule đã chặn (**Rollback**) và ghi đầy đủ vòng đời trạng thái vào Audit Store.

---

## 4. Sơ đồ luồng TSRO đề xuất cho Eldreda

```mermaid
flowchart LR
    A["Alert & Correlation (Pha 2)"] --> B["Evidence Gate (Sigma + CTI TTL + Blast Radius)"]
    B --> C{"Policy Engine (Bounded Authority YAML)"}
    C -->|"IOC don le / Thieu bang chung"| D["RECOMMEND (Chi ghi log va goi y)"]
    C -->|"Tai san nhay cam / Can xac nhan"| E["PREPARE_HITL (Cho Analyst duyet)"]
    C -->|"Kill Chain da tang + Ngoai Protected List"| F["AUTO_EXECUTE (Block kem TTL)"]
    F --> G["Verify Outcome (Kiem tra Firewall/WAF)"]
    E -->|"Analyst Approve"| F
    G --> H["SQLite Audit & TrustEvidenceRecord (Pha 6)"]
    H -->|"HITL Override: FALSE_POSITIVE"| I["Auto Rollback (Go rule & Verify lai)"]
```

---

## 5. Lọc nhiễu theo kỷ luật Local & Lean Stack

| Hạng mục trong báo cáo | Quyết định cho Eldreda | Lý do |
| :--- | :--- | :--- |
| **Vendor Platformization / Cortex XSIAM / Cloud Data Lake** | **Bỏ qua** | Không chạy Cloud/SIEM thương mại; giữ nguyên kiến trúc 100% cục bộ (SQLite + Parquet/DuckDB). |
| **Chạy nhiều Frontier LLM / Multi-Agent nặng** | **Bỏ qua** | RTX 3050 4GB VRAM chỉ chạy gọn `qwen2.5:3b`; lớp kiểm soát quyền phải là policy tất định. |
| **Bounded Authority + Evidence Gate + HITL Rollback** | **Áp dụng** | Khớp trực tiếp khoảng trống giữa phát hiện (Pha 2) và phản ứng (Pha 3–6), kết nối chặt sang `VN-Digital-Trust`. |

---

## 6. Đối chiếu hiện trạng Eldreda & Giá trị phỏng vấn

- **Điểm đã mạnh sẵn:** Eldreda đã đáp ứng tốt *Architectural Alignment* và *Production Delivery* ở chặng thu thập – điều tra (Fluent Bit, Priority Queue, Two-Tier Triage, Benchmark F1/FNR, Retry/Fallback, Kùzu Blast Radius, OCSF trên Rust).
- **Điểm khuyết cần lấp:** Trong [src/soar_client.py](../../../archive/python_v2/src/soar_client.py) và luồng SOAR (`data/waf_blocklist.conf`), hành động chặn đang đi theo hướng nhị phân; [src/audit_store.py](../../../archive/python_v2/src/audit_store.py) và [eldreda/src/storage/sqlite.rs](../../../eldreda/src/storage/sqlite.rs) đã có HITL override nhưng chưa kích hoạt **Rollback** ngược lại tầng Firewall/WAF; `TrustEvidenceRecord` chưa ghi kèm `policy_id`, `authority_tier` và bằng chứng kiểm chứng sau hành động.
- **Điểm nhấn phỏng vấn SecOps:** Giải thích rành mạch cách giải quyết *Action Gap* và *OWASP LLM08 (Excessive Agency)* bằng **Bounded Authority** tất định thay vì để LLM tự quyết định chặn hạ tầng.
