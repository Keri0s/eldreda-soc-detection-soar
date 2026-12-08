from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field, field_validator
class TriageStatus(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BENIGN_PROBE = "BENIGN_PROBE"
    SUSPICIOUS = "SUSPICIOUS"

class PriorityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class AlertMetadata(BaseModel):
    action: str = "allowed"
    gid: int = 1
    signature_id: int
    signature: str
    category: Optional[str] = None
    severity: int = 3

class HttpMetadata(BaseModel):
    hostname: Optional[str] = None
    url: Optional[str] = None
    http_user_agent: Optional[str] = None
    http_method: Optional[str] = None
    status: Optional[int] = None
    length: Optional[int] = None
    response_snippet: Optional[str] = None

class FlowMetadata(BaseModel):
    bytes_toserver: Optional[int] = 0
    bytes_toclient: Optional[int] = 0
    pkts_toserver: Optional[int] = 0
    pkts_toclient: Optional[int] = 0
    state: Optional[str] = None

class SuricataEvent(BaseModel):
    timestamp: str
    flow_id: int
    event_type: str
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    proto: str
    alert: AlertMetadata
    http: Optional[HttpMetadata] = None
    flow: Optional[FlowMetadata] = None

class RuleKnowledge(BaseModel):
    signature: str
    category: str
    mitre_technique: str
    severity_hint: str
    fp_conditions: List[str] = Field(default_factory=list)
    playbook: str

class MitreKnowledge(BaseModel):
    technique_id: str
    name: str
    tactic: str
    description: str
    mitigation: str

class EnrichedAlertContext(BaseModel):
    event: SuricataEvent
    rule_info: Optional[RuleKnowledge] = None
    mitre_info: Optional[MitreKnowledge] = None

class TriageVerdict(BaseModel):
    event_flow_id: int
    signature_id: int
    signature_name: str
    verdict: TriageStatus
    priority: PriorityLevel
    confidence_score: float = Field(ge=0.0, le=1.0, description="Confidence score from 0.0 to 1.0")
    mitre_technique: Optional[str] = None
    summary: str
    key_evidence: List[str] = Field(default_factory=list)
    recommended_action: str
    tools_invoked: List[str] = Field(default_factory=list)
    tier_resolved: str = "tier1_slm"   # "tier0_fast" | "tier1_slm" | "heuristic_fallback"
    latency_ms: float = 0.0
    pii_masked: bool = False
    @field_validator("confidence_score", mode="before")
    @classmethod
    def normalize_confidence(cls, v):
        """Tự chuẩn hóa nếu SLM trả theo thang 0-100 (VD: 95 -> 0.95)."""
        if isinstance(v, (int, float)) and 1.0 < v <= 100.0:
            return round(v / 100.0, 4)
        return v