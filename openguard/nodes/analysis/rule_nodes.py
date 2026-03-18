import json
from typing import Dict, Any, List
from openguard.core.analysis import _extract_json_object
from openguard.core.state import AgentState

def build_gating_decision(relation_facts: Dict[str, Any], guard_evidence_state: str) -> Dict[str, Any]:
    blockers: List[str] = []
    guard_state = guard_evidence_state if guard_evidence_state in {"present", "absent", "unknown"} else "unknown"
    
    if relation_facts.get("resource_id_user_controlled") and guard_state == "absent":
        blockers.append("资源ID可控但未识别到所有权/角色校验")
    if relation_facts.get("sensitive_action_present") and guard_state == "absent":
        blockers.append("敏感动作缺少明确授权守卫")
        
    ready = len(blockers) == 0
    return {
        "ready_for_decision": ready,
        "quality": "high" if ready else "low",
        "blockers": blockers[:6],
        "guard_evidence_state": guard_state,
    }

def build_rule_decision(access_context: Dict[str, Any], relation_facts: Dict[str, Any], gating_decision: Dict[str, Any]) -> Dict[str, Any]:
    # Placeholder for _build_rule_decision logic
    return {"verdict": "unknown", "risk_level": "low"}
