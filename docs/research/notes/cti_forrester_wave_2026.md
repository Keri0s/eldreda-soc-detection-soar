# Ghi Chú Nghiên Cứu: The Forrester Wave™ — External Threat Intelligence Service Providers (Q3 2026)

- **Ngày thu thập:** 2026-11-30
- **Nguồn:** [The Forrester Wave™: External Threat Intelligence Service Providers, Q3 2026](https://reprint.forrester.com/reports/the-forrester-wavetm-external-threat-intelligence-service-providers-b53f0ee4/index.html) — *Forrester Research (công bố tháng 9/2026).*
- **Đối chiếu khung chuẩn:** SANS PICERL (Pha 1 Preparation, Pha 2 Identification) | Pyramid of Pain | Cyber Kill Chain | OCSF | STIX / MITRE ATT&CK

---

## 1. Luận điểm cốt lõi (Q3 2026)

1. **ETI chuyển vai thành "hệ thần kinh" (Nervous System) của AI SOC:** Tình báo mối đe dọa bên ngoài không còn dừng ở danh sách IOC rời rạc hay báo cáo PDF đọc cho biết, mà nuôi dữ liệu ngữ cảnh trực tiếp cho quy trình phát hiện và phản ứng tự động.
2. **Phạm vi đánh giá thị trường:** Forrester đánh giá **10 nhà cung cấp** (CrowdStrike, Recorded Future, Google, Flashpoint, ReliaQuest, Fortinet, Netcraft, ZeroFox, Doppel, TrendAI) dựa trên **17 tiêu chí Current Offering**, **6 tiêu chí Strategy** và **Market Presence**.

---

## 2. Bốn xu hướng kỹ thuật định hình ETI 2026

1. **Operationalized PIRs (Yêu cầu Tình báo Ưu tiên được mã hóa thành vận hành):**
   - Thay vì nuốt hàng triệu IOC tràn lan gây bão cảnh báo, tổ chức định nghĩa rõ **PIRs** (*đối tượng tấn công nào đáng ngại, tài sản nào là sinh tử, lỗ hổng/TTP nào chạm đúng tech stack*) và nhúng thẳng vào truy vấn, chấm điểm ưu tiên và đo lường giảm rủi ro.
2. **Intelligence Graph & Tương quan đa miền:**
   - Nối liền ngữ cảnh bên ngoài (`Threat Actor ➔ Campaign ➔ TTP / CVE`) với tài sản bên trong tổ chức để trả lời nhanh mức độ ảnh hưởng thực tế thay vì chỉ tra cứu IP đơn lẻ ở tầng đáy Pyramid of Pain.
3. **Hệ sinh thái mở (Open Frameworks, chống Vendor Lock-in):**
   - Người mua doanh nghiệp ưu tiên chuẩn mở như **OCSF (Open Cybersecurity Schema Framework)** để luồng tình báo và telemetry chảy thông suốt qua nhiều công cụ khác nhau.
4. **Phân rã sâu mảng Digital Risk Protection (DRP):**
   - Tách rõ các trụ cột chuyên biệt: *Deep/Dark Web Monitoring*, *Brand Protection*, *Executive Protection*, *Fraud Intelligence* và *Third-Party / Supply Chain Intelligence*.

---

## 3. Lọc nhiễu cho đồ án Local (Giữ vs Bỏ)

| Hạng mục trong Forrester Q3 2026 | Quyết định cho Eldreda | Lý do |
| :--- | :--- | :--- |
| **Deep/Dark Web, Fraud Marketplace, Brand & Executive Protection** | **Bỏ qua** | Dữ liệu độc quyền cần hạ tầng thu thập toàn cầu của vendor thương mại; làm giả ở local không thực tế. |
| **Operationalized PIRs (PIR-as-Code)** | **Áp dụng** | Chỉ cần 1 file YAML cục bộ định nghĩa ưu tiên tài sản/TTP/CVE để điều chỉnh trọng số `P0/P1/P2` theo đúng khẩu vị rủi ro. |
| **Intelligence Graph (External Threat ➔ Internal Asset)** | **Áp dụng** | Mở rộng trực tiếp từ **Kùzu Graph DB** ([src/topology_graph.py](../../../archive/python_v2/src/topology_graph.py)) đang vẽ Blast Radius nội bộ. |
| **Chuẩn mở OCSF & IOC TTL Decay** | **Tiếp tục phát huy** | Eldreda Rust v3.0 đã chuẩn hóa theo OCSF; [src/cti_client.py](../../../archive/python_v2/src/cti_client.py) và [eldreda/src/detection/ioc_decay.rs](../../../eldreda/src/detection/ioc_decay.rs) đã xử lý suy giảm tuổi thọ IP. |

---

## 4. Bức tranh chiến lược khi ghép cặp SACR 2026 + Forrester Q3 2026

Khi đặt hai báo cáo 2026 cạnh nhau theo **6 pha SANS PICERL**, chúng đứng ở đúng hai đầu vào – ra của lõi **Eldreda**:

| Vị trí trong vòng đời SOC | Nguồn chuẩn 2026 | Cơ chế cốt lõi | Liên hệ repo Eldreda |
| :--- | :--- | :--- | :--- |
| **Đầu vào & Dẫn hướng** *(Pha 1–2)* | **Forrester Wave ETI (Q3 2026)** | **PIR-as-Code + Threat-to-Asset Graph + OCSF** | Đã có OCSF, Sigma, Hybrid RAG, IOC TTL Decay, Kùzu Graph. *Thiếu lớp PIRs dẫn hướng.* |
| **Lõi Xử lý & Suy luận** *(Pha 2)* | **Eldreda Core** *(Python v2.0 / Rust v3.0)* | **Local SLM (`qwen2.5:3b`) + Cross-Source Correlator** | Đã hoàn thiện và benchmark ổn định ([STATUS.md](../../../STATUS.md)). |
| **Đầu ra & Quản trị hành động** *(Pha 3–6)* | **SACR AI SOC Technoscope (2026)** | **TSRO: Bounded Authority + Verification/Rollback + Evidence Continuity** | Đã có Mock Firewall, `waf_blocklist.conf`, SQLite HITL, `TrustEvidenceRecord`. *Thiếu lớp phân quyền & Rollback.* |

### Ba hướng phát triển đồ án để cân nhắc trước khi chốt

1. **Hướng A — Chuyên sâu "Trusted Response / Đóng Action Gap" *(nghiêng về SACR)*:** Tập trung vào Bounded Authority, Evidence Gate, Rollback gắn HITL và nâng cấp bằng chứng cho `VN-Digital-Trust`.
2. **Hướng B — Chuyên sâu "Threat-Informed Detection" *(nghiêng về Forrester)*:** Tập trung vào `configs/pirs.yml`, mở rộng Kùzu Intelligence Graph nối `Actor/TTP/CVE ➔ Asset`, và chấm điểm ưu tiên động theo ngữ cảnh tổ chức.
3. **Hướng C — "Closed-Loop Mini-SOC" *(1 lát cắt tinh gọn mỗi đầu)*:** Kết hợp **PIR-as-Code** ở đầu vào (chấm trọng số `P0/P1/P2`) với **Bounded Authority + HITL Rollback** ở đầu ra (kiểm soát hành động & hoàn tác), tạo vòng khép kín chuẩn 2026 nhưng vẫn gọn nhẹ 100% local.
