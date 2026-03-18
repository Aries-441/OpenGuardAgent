from typing import Any, Dict, List, Literal, TypedDict


UpstreamEvidenceType = Literal[
    "filter_chain",
    "interceptor",
    "security_config",
    "pre_auth_check",
    "upstream_caller",
]


class EntryCandidate(TypedDict):
    symbol: str
    file_path: str
    line_start: int
    line_end: int
    risk_score: float
    reason_tags: List[str]
    snippet: str


class UpstreamEvidence(TypedDict):
    component: str
    type: UpstreamEvidenceType
    file_path: str
    line_range: List[int]
    snippet: str
    relation: str
    confidence: float
    match_reason: str


class UpstreamContext(TypedDict):
    route_hints: List[Dict[str, Any]]
    filter_chain_candidates: List[UpstreamEvidence]
    security_config_refs: List[UpstreamEvidence]
    pre_auth_checks: List[UpstreamEvidence]
    evidence_snippets: List[UpstreamEvidence]


class ReconContext(TypedDict):
    frameworks: List[str]
    auth_frameworks: List[str]
    global_security_policies: List[str]
    entry_candidates: List[EntryCandidate]
    risk_files_seed: List[str]
    upstream_evidence: List[UpstreamEvidence]
    confidence: float
    errors: List[str]


class ProjectProfileHandoff(TypedDict):
    project_id: str
    scan_id: str
    recon_context: ReconContext
    suggested_plan: Dict[str, Any]


class AnalysisTaskHandoff(TypedDict):
    """
    Task dispatched from Orchestrator to Analysis Worker.
    Heavily inspired by DeepAudit's TaskHandoff to provide rich context.
    """
    scan_id: str
    task_id: str
    
    # 1. Target Specification
    selected_entry_symbol: str
    selected_entry_file: str
    selected_line_range: List[int]
    
    # 2. Global Context & Recon Insights
    global_security_policies: List[str]
    tech_stack: List[str]
    auth_frameworks: List[str]
    
    # 3. Direct Upstream Evidence (Filter Chains, Configs)
    upstream_context: UpstreamContext
    
    # 4. Orchestrator Suggestions
    attention_points: List[str]  # e.g., "Pay attention to missing method-level @PreAuthorize"
    
    # 5. Execution Constraints
    budget_hint: Dict[str, Any]



class AnalysisResultHandoff(TypedDict):
    task_id: str
    entry_symbol: str
    verdict: str
    risk_level: str
    rationale: str
    evidence_graph: Dict[str, Any]
    metrics: Dict[str, Any]

