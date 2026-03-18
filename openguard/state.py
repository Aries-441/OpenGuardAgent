from typing import Any, Dict, List, Literal, TypedDict


Verdict = Literal["vuln", "non-vuln", "need_more_evidence"]
RiskLevel = Literal["low", "medium", "high"]


class ScanMetrics(TypedDict):
    llm_calls: int
    prompt_chars: int
    response_chars: int


class BudgetUsage(TypedDict):
    tool_calls: int
    tool_budget: int
    rounds: int
    max_rounds: int


class ScanResult(TypedDict):
    verdict: Verdict
    risk_level: RiskLevel
    auth_evidence: List[str]
    missing_checks: List[str]
    poc_payload: str
    rationale: str
    metrics: ScanMetrics
    raw_output: str
    fallback_used: bool
    extra: Dict[str, Any]
