from src.parser import EveJsonParser
from src.knowledge import KnowledgeBase
from src.models import TriageStatus, PriorityLevel

def test_parse_sample_eve():
    events = EveJsonParser.parse_file("data/sample_eve.json")
    assert len(events) == 5
    first_event = events[0]
    assert first_event.flow_id == 1001
    assert first_event.alert.signature_id == 2100498
    assert first_event.http is not None
    assert first_event.http.status == 200

def test_knowledge_enrichment():
    kb = KnowledgeBase()
    events = EveJsonParser.parse_file("data/sample_eve.json")
    ctx = kb.enrich(events[0])
    
    assert ctx.rule_info is not None
    assert ctx.rule_info.mitre_technique == "T1190"
    assert ctx.mitre_info is not None
    assert ctx.mitre_info.tactic == "Initial Access"
