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
    entry_candidates: List[EntryCandidate]
    risk_files_seed: List[str]
    upstream_evidence: List[UpstreamEvidence]
    confidence: float
    errors: List[str]


class ReconToAnalysisHandoff(TypedDict):
    scan_id: str
    selected_entry_symbol: str
    selected_entry_file: str
    selected_line_range: List[int]
    recon_context: ReconContext
    upstream_context: UpstreamContext
    budget_hint: Dict[str, Any]
