import json
from pathlib import Path
from typing import Dict, Optional
from src.models import (
    SuricataEvent,
    RuleKnowledge,
    MitreKnowledge,
    EnrichedAlertContext
)

class KnowledgeBase:
    """Quản lý tri thức bảo mật: MITRE ATT&CK và giải thích Suricata Rule."""

    def __init__(self, data_dir: str | Path = "data/knowledge"):
        self.data_dir = Path(data_dir)
        self.rules: Dict[str, RuleKnowledge] = {}
        self.mitre: Dict[str, MitreKnowledge] = {}
        self._load_data()

    def _load_data(self):
        rules_path = self.data_dir / "suricata_rules.json"
        if rules_path.exists():
            with open(rules_path, "r", encoding="utf-8") as f:
                raw_rules = json.load(f)
                for sid, r in raw_rules.items():
                    self.rules[str(sid)] = RuleKnowledge(
                        signature=r.get("signature", ""),
                        category=r.get("category", ""),
                        mitre_technique=r.get("mitre_technique", ""),
                        severity_hint=r.get("severity_hint", "Medium"),
                        fp_conditions=r.get("fp_conditions", []),
                        playbook=r.get("playbook", "")
                    )

        mitre_path = self.data_dir / "mitre_attack.json"
        if mitre_path.exists():
            with open(mitre_path, "r", encoding="utf-8") as f:
                raw_mitre = json.load(f)
                for tid, m in raw_mitre.items():
                    self.mitre[tid] = MitreKnowledge(
                        technique_id=tid,
                        name=m.get("name", ""),
                        tactic=m.get("tactic", ""),
                        description=m.get("description", ""),
                        mitigation=m.get("mitigation", "")
                    )

    def get_rule_info(self, signature_id: int) -> Optional[RuleKnowledge]:
        return self.rules.get(str(signature_id))

    def get_mitre_info(self, technique_id: str) -> Optional[MitreKnowledge]:
        return self.mitre.get(technique_id)

    def enrich(self, event: SuricataEvent) -> EnrichedAlertContext:
        rule_info = self.get_rule_info(event.alert.signature_id)
        mitre_info = None
        if rule_info and rule_info.mitre_technique:
            mitre_info = self.get_mitre_info(rule_info.mitre_technique)

        return EnrichedAlertContext(
            event=event,
            rule_info=rule_info,
            mitre_info=mitre_info
        )
