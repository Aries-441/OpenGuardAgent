from pathlib import Path
from typing import Any, Dict, List

from langgraph.graph import END, START, StateGraph

from openguard.nodes import (
    AgentState,
    action_route,
    agent_decide_node,
    budget_guard_node,
    context_retrieval_auth_first_node,
    knowledge_retrieval_node,
    critic_node,
    fallback_mode_node,
    finalize_node,
    gating_node,
    evidence_bootstrap_node,
    init_tooling_state,
    relation_infer_node,
    report_node,
    semantic_prepare_delta_node,
    semantic_prepare_node,
    semantic_refresh_decide_node,
    semantic_refresh_route,
    tool_execute_node,
)
from openguard.infra.llm_client import LLMClient
from .state import ScanResult


def build_analysis_graph() -> Any:
    """Builds the Analysis Subgraph (Single Entry Point Analysis)"""
    graph = StateGraph(AgentState)
    graph.add_node("evidence_bootstrap", evidence_bootstrap_node)
    graph.add_node("context_retrieval_auth_first", context_retrieval_auth_first_node)
    graph.add_node("knowledge_retrieval", knowledge_retrieval_node)
    graph.add_node("semantic_prepare", semantic_prepare_node)
    graph.add_node("relation_infer", relation_infer_node)
    graph.add_node("gating", gating_node)
    graph.add_node("agent_decide", agent_decide_node)
    graph.add_node("tool_execute", tool_execute_node)
    graph.add_node("semantic_refresh_decide", semantic_refresh_decide_node)
    graph.add_node("semantic_prepare_delta", semantic_prepare_delta_node)
    graph.add_node("budget_guard", budget_guard_node)
    graph.add_node("critic", critic_node)
    graph.add_node("finalize", finalize_node)
    graph.add_node("fallback_mode", fallback_mode_node)
    graph.add_node("report", report_node)

    graph.add_edge(START, "evidence_bootstrap")
    graph.add_edge("evidence_bootstrap", "context_retrieval_auth_first")
    graph.add_edge("context_retrieval_auth_first", "knowledge_retrieval")
    graph.add_edge("knowledge_retrieval", "semantic_prepare")
    graph.add_edge("semantic_prepare", "relation_infer")
    graph.add_edge("relation_infer", "gating")
    graph.add_edge("gating", "agent_decide")
    graph.add_conditional_edges(
        "agent_decide",
        action_route,
        {
            "agent_decide": "agent_decide",
            "tool_execute": "tool_execute",
            "finalize": "finalize",
            "fallback_mode": "fallback_mode",
            "critic": "critic",
        },
    )
    graph.add_edge("tool_execute", "semantic_refresh_decide")
    graph.add_conditional_edges(
        "semantic_refresh_decide",
        semantic_refresh_route,
        {
            "semantic_prepare_delta": "semantic_prepare_delta",
            "budget_guard": "budget_guard",
        },
    )
    graph.add_edge("semantic_prepare_delta", "relation_infer")
    graph.add_conditional_edges(
        "budget_guard",
        action_route,
        {
            "agent_decide": "agent_decide",
            "tool_execute": "tool_execute",
            "semantic_prepare_delta": "semantic_prepare_delta",
            "budget_guard": "budget_guard",
            "finalize": "finalize",
            "fallback_mode": "fallback_mode",
            "critic": "critic",
        },
    )
    graph.add_conditional_edges(
        "critic",
        action_route,
        {
            "agent_decide": "agent_decide",
            "finalize": "finalize",
        },
    )
    graph.add_edge("finalize", "report")
    graph.add_edge("fallback_mode", "report")
    graph.add_edge("report", END)
    return graph.compile()


def _initial_state(
    entry_symbol: str,
    snippets: List[Dict[str, Any]],
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    unified_index_path: str,
    max_retries: int,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    recon_context: Dict[str, Any] | None = None,
    recon_selected_entry: Dict[str, Any] | None = None,
    upstream_context: Dict[str, Any] | None = None,
) -> AgentState:
    tooling_state = init_tooling_state(str(unified_index_path), str(project_root))
    return {
        "entry_symbol": entry_symbol,
        "code_snippets": snippets,
        "entry_evidence_bootstrap_enabled": entry_evidence_bootstrap_enabled,
        "bootstrap_context": {},
        "extracted_context": {},
        "code_context_docs": [],
        "auth_context_docs": [],
        "knowledge_context_docs": [],
        "prompt": "",
        "raw_output": "",
        "verdict": "non-vuln",
        "risk_level": "medium",
        "auth_evidence": [],
        "missing_checks": [],
        "poc_payload": "",
        "rationale": "",
        "retry_count": 0,
        "max_retries": max_retries,
        "error_trace": "",
        "fallback_used": False,
        "llm_calls": 0,
        "client": client,
        "model": model,
        "temperature": temperature,
        "project_root": str(project_root),
        "knowledge_base_enabled": knowledge_base_enabled,
        "round": 0,
        "max_rounds": max_rounds,
        "tool_calls": 0,
        "tool_budget": tool_budget,
        "tool_timeout_ms": tool_timeout_ms,
        "pending_action": {"action": "agent_decide"},
        "tool_history": [],
        "evidence_snippets": [],
        "analysis_notes": [],
        "decision_trace": [],
        "tool_error_count": 0,
        "error_codes": [],
        "tools_schema": tooling_state["tools_schema"],
        "tool_registry": tooling_state["tool_registry"],
        "pending_verdict": {},
        "critic_history": [],
        "critic_retry_count": 0,
        "lite_review_flags": {},
        "access_context": {},
        "relation_facts": {},
        "gating_decision": {},
        "rule_decision": {},
        "local_context_aug": {},
        "bootstrap_grace_used": False,
        "retrieval_coverage": {},
        "semantic_state": {},
        "guard_evidence_state": "unknown",
        "semantic_revision": 0,
        "semantic_refresh_reason": "",
        "missing_fact_types": [],
        "missing_fact_strategy": {},
        "semantic_refresh_enabled": semantic_refresh_enabled,
        "auth_first_retrieval_enabled": auth_first_retrieval_enabled,
        "auth_lookup_enabled": auth_lookup_enabled,
        "unified_index_path": str(unified_index_path),
        "evidence_graph": {},
        "decision_context": {},
        "recon_context": recon_context or {},
        "recon_selected_entry": recon_selected_entry or {},
        "upstream_context": upstream_context or {},
        "handoff_trace": [],
        "final_result": {
            "verdict": "non-vuln",
            "risk_level": "low",
            "auth_evidence": [],
            "missing_checks": [],
            "poc_payload": "",
            "rationale": "",
            "metrics": {"llm_calls": 0, "prompt_chars": 0, "response_chars": 0},
            "raw_output": "",
            "fallback_used": False,
            "extra": {},
        },
    }


def invoke_scan_graph(
    entry_symbol: str,
    snippets: List[Dict[str, Any]],
    client: LLMClient,
    model: str = "qwen3:8b",
    temperature: float = 0.1,
    index_path: Path | None = None,
    project_root: Path | None = None,
    max_retries: int = 3,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    unified_index_path: str = "",
    recon_context: Dict[str, Any] | None = None,
    recon_selected_entry: Dict[str, Any] | None = None,
    upstream_context: Dict[str, Any] | None = None,
) -> ScanResult:
    if not str(unified_index_path).strip():
        raise ValueError("unified_index_path is required")
    graph = build_analysis_graph()
    state = _initial_state(
        entry_symbol=entry_symbol,
        snippets=snippets,
        client=client,
        model=model,
        temperature=temperature,
        index_path=index_path or Path(unified_index_path).expanduser().resolve(),
        project_root=project_root or Path.cwd().resolve(),
        unified_index_path=str(Path(unified_index_path).expanduser().resolve()),
        max_retries=max_retries,
        knowledge_base_enabled=knowledge_base_enabled,
        tool_budget=tool_budget,
        max_rounds=max_rounds,
        tool_timeout_ms=tool_timeout_ms,
        entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
        semantic_refresh_enabled=semantic_refresh_enabled,
        auth_first_retrieval_enabled=auth_first_retrieval_enabled,
        auth_lookup_enabled=auth_lookup_enabled,
        recon_context=recon_context,
        recon_selected_entry=recon_selected_entry,
        upstream_context=upstream_context,
    )
    output = graph.invoke(state)
    return output["final_result"]
