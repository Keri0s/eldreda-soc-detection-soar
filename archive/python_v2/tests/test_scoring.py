import pytest
from src.scoring_engine import DynamicTrustScoringEngine
from src.models import TriageVerdict, TriageStatus, PriorityLevel

def test_initial_trust_score():
    engine = DynamicTrustScoringEngine(baseline_score=100.0)
    summary = engine.get_summary()
    assert summary["trust_score"] == 100.0
    assert "EXCELLENT_TRUST" in summary["trust_level"]

def test_critical_true_positive_penalizes_score():
    engine = DynamicTrustScoringEngine(baseline_score=100.0)
    verdict = TriageVerdict(
        event_flow_id=1001,
        signature_id=2100498,
        signature_name="SQL Injection",
        verdict=TriageStatus.TRUE_POSITIVE,
        priority=PriorityLevel.CRITICAL,
        confidence_score=0.95,
        summary="Khai thác SQLi thành công",
        recommended_action="Chặn IP"
    )
    rec = engine.evaluate_verdict(verdict)
    assert rec.score_delta == -25
    assert engine.scorecard.current_score == 75.0
    assert rec.compliance_control_mapped == "CTL-APP-DEFENSE-CRIT"

def test_false_positive_rewards_compliance():
    engine = DynamicTrustScoringEngine(baseline_score=90.0)
    verdict = TriageVerdict(
        event_flow_id=1004,
        signature_id=2014757,
        signature_name="phpMyAdmin",
        verdict=TriageStatus.FALSE_POSITIVE,
        priority=PriorityLevel.LOW,
        confidence_score=0.98,
        summary="Quét nội bộ định kỳ Nessus",
        recommended_action="Whitelist"
    )
    rec = engine.evaluate_verdict(verdict)
    assert rec.score_delta == +2
    assert engine.scorecard.current_score == 92.0
    assert rec.compliance_control_mapped == "CTL-PERIODIC-VULN-SCAN"

def test_score_clamped_between_0_and_100():
    engine = DynamicTrustScoringEngine(baseline_score=10.0)
    # Trừ 25 điểm khi đang có 10 điểm -> kẹp ở 0.0
    verdict = TriageVerdict(
        event_flow_id=999,
        signature_id=123,
        signature_name="Exploit",
        verdict=TriageStatus.TRUE_POSITIVE,
        priority=PriorityLevel.CRITICAL,
        confidence_score=1.0,
        summary="Exploit",
        recommended_action="Isolate"
    )
    engine.evaluate_verdict(verdict)
    assert engine.scorecard.current_score == 0.0
