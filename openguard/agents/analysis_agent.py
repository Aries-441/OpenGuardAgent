from pathlib import Path
from typing import Any, Dict, List

from ..graph import invoke_scan_graph
from ..llm_client import LLMClient
from ..state import ScanResult


def run_analysis_task(
    entry_symbol: str,
    snippets: List[Dict[str, Any]],
    client: LLMClient,
    model: str = "qwen3:8b",
    temperature: float = 0.1,
    index_path: Path | None = None,
    project_root: Path | None = None,
    max_retries: int = 3,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 4,
    max_rounds: int = 6,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    recon_context: Dict[str, Any] | None = None,
    recon_selected_entry: Dict[str, Any] | None = None,
    upstream_context: Dict[str, Any] | None = None,
) -> ScanResult:
    return invoke_scan_graph(
        entry_symbol=entry_symbol,
        snippets=snippets,
        client=client,
        model=model,
        temperature=temperature,
        index_path=index_path,
        project_root=project_root,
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
