from datetime import datetime
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from src.models import TriageVerdict, TriageStatus, PriorityLevel


class TrustEvidenceRecord(BaseModel):
    """Bản ghi bằng chứng kỹ thuật sẵn sàng tích hợp vào VN-Digital-Trust."""
    timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())
    event_flow_id: int
    signature: str
    target_system: str = "Billing & Invoicing Portal"
    verdict: str
    priority: str
    confidence_score: float
    mitre_technique: Optional[str] = None
    score_delta: int
    evidence_summary: str
    compliance_control_mapped: str
    vdt_status: str = "VERIFIED_EVIDENCE"


class TrustScorecard(BaseModel):
    """Bảng điểm tín nhiệm số của một tổ chức/hệ thống."""
    system_name: str
    current_score: float = 100.0
    baseline_score: float = 100.0
    total_alerts_analyzed: int = 0
    true_positives_count: int = 0
    false_positives_count: int = 0
    benign_probes_count: int = 0
    suspicious_count: int = 0
    evidence_history: List[TrustEvidenceRecord] = Field(default_factory=list)


class DynamicTrustScoringEngine:
    """Động cơ tính toán Điểm Tín nhiệm Động (Dynamic Trust Scoring) kết nối VN-Digital-Trust."""

    def __init__(self, baseline_score: float = 100.0, system_name: str = "Corporate ERP & Billing"):
        self.scorecard = TrustScorecard(
            system_name=system_name,
            current_score=baseline_score,
            baseline_score=baseline_score
        )

    def evaluate_verdict(self, verdict: TriageVerdict, target_system: Optional[str] = None) -> TrustEvidenceRecord:
        """Đánh giá tác động của phán quyết an ninh đối với Điểm Tín nhiệm Số."""
        sys_name = target_system or self.scorecard.system_name
        self.scorecard.total_alerts_analyzed += 1
        delta = 0
        control_id = "CTL-MONITORING-01"

        # 1. Tấn công xâm nhập thành công (TRUE_POSITIVE)
        if verdict.verdict == TriageStatus.TRUE_POSITIVE:
            self.scorecard.true_positives_count += 1
            if verdict.priority == PriorityLevel.CRITICAL:
                delta = -25
                control_id = "CTL-APP-DEFENSE-CRIT"
            elif verdict.priority == PriorityLevel.HIGH:
                delta = -15
                control_id = "CTL-APP-DEFENSE-HIGH"
            else:
                delta = -10
                control_id = "CTL-NET-DEFENSE-MED"

        # 2. Hoạt động quét thăm dò bị chặn/không tồn tại (BENIGN_PROBE)
        elif verdict.verdict == TriageStatus.BENIGN_PROBE:
            self.scorecard.benign_probes_count += 1
            delta = -1  # Phạt nhẹ bề mặt tấn công bị lộ diện
            control_id = "CTL-WAF-GATEWAY"

        # 3. Cảnh báo giả do máy quét nội bộ được ủy quyền (FALSE_POSITIVE)
        elif verdict.verdict == TriageStatus.FALSE_POSITIVE:
            self.scorecard.false_positives_count += 1
            # Thưởng điểm tuân thủ: Bằng chứng doanh nghiệp đang rà quét điểm yếu định kỳ
            delta = +2
            control_id = "CTL-PERIODIC-VULN-SCAN"

        # 4. Đang nghi vấn (SUSPICIOUS)
        else:
            self.scorecard.suspicious_count += 1
            delta = -2
            control_id = "CTL-SOC-INVESTIGATION"

        # Cập nhật điểm và kẹp giá trị trong khoảng [0, 100]
        new_score = max(0.0, min(100.0, self.scorecard.current_score + delta))
        self.scorecard.current_score = new_score

        # Tạo bản ghi Bằng chứng cho VN-Digital-Trust
        record = TrustEvidenceRecord(
            event_flow_id=verdict.event_flow_id,
            signature=verdict.signature_name,
            target_system=sys_name,
            verdict=verdict.verdict.value,
            priority=verdict.priority.value,
            confidence_score=verdict.confidence_score,
            mitre_technique=verdict.mitre_technique,
            score_delta=delta,
            evidence_summary=verdict.summary,
            compliance_control_mapped=control_id,
            vdt_status="VERIFIED_EVIDENCE"
        )

        self.scorecard.evidence_history.append(record)
        return record

    def get_summary(self) -> Dict[str, Any]:
        """Tóm tắt tình trạng tín nhiệm hiện thời."""
        return {
            "system_name": self.scorecard.system_name,
            "trust_score": round(self.scorecard.current_score, 1),
            "trust_level": self._resolve_trust_level(self.scorecard.current_score),
            "total_alerts": self.scorecard.total_alerts_analyzed,
            "true_positives": self.scorecard.true_positives_count,
            "compliance_bonuses": self.scorecard.false_positives_count,
            "total_evidence_records": len(self.scorecard.evidence_history)
        }

    @staticmethod
    def _resolve_trust_level(score: float) -> str:
        if score >= 90:
            return "EXCELLENT_TRUST (Hạng A - Rất uy tín)"
        elif score >= 75:
            return "GOOD_TRUST (Hạng B - Đạt chuẩn)"
        elif score >= 50:
            return "MODERATE_RISK (Hạng C - Cần giám sát)"
        else:
            return "HIGH_RISK_WARNING (Hạng D - Báo động đỏ)"
