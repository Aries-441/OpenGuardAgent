import argparse
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from openguard.core.graph import invoke_scan_graph
from openguard.infra.indexer import build_index, lookup, trace
from openguard.infra.llm_client import LLMClient, build_client
from openguard.core.recon import build_recon_handoff, run_recon
from openguard.infra.config import settings


def _resolve_path(path_str: str) -> Path:
    return Path(path_str).expanduser().resolve()


def _default_data_path() -> Path:
    return (Path(__file__).resolve().parents[1] / "data" / "openguard_eval.jsonl").resolve()


def _parse_multi_files_arg(files_arg: str, files_file: str) -> List[Path]:
    items: List[str] = []
    if str(files_arg).strip():
        parts = [x.strip() for x in str(files_arg).split(",")]
        items.extend([x for x in parts if x])
    if str(files_file).strip():
        path = _resolve_path(files_file)
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            items.append(line)
    resolved: List[Path] = []
    seen = set()
    for raw in items:
        fp = _resolve_path(raw)
        key = str(fp).lower()
        if key in seen:
            continue
        seen.add(key)
        resolved.append(fp)
    return resolved


def _parse_target_files_arg(target_files: str, target_files_file: str) -> List[str]:
    items: List[str] = []
    if str(target_files).strip():
        parts = [x.strip() for x in str(target_files).split(",")]
        items.extend([x for x in parts if x])
    if str(target_files_file).strip():
        path = _resolve_path(target_files_file)
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            items.append(line)
    dedup: List[str] = []
    seen = set()
    for item in items:
        key = item.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        dedup.append(item.strip())
    return dedup


def _scan_multiple_files(
    file_paths: List[Path],
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    limit: int,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    enable_recon: bool = False,
    recon_top_k: int = 5,
    recon_pick_strategy: str = "top1",
) -> Dict[str, Any]:
    selected = file_paths[: max(1, int(limit))]
    items: List[Dict[str, Any]] = []
    for fp in selected:
        payload = _scan_single_file(
            file_path=fp,
            client=client,
            model=model,
            temperature=temperature,
            index_path=index_path,
            project_root=project_root,
            knowledge_base_enabled=knowledge_base_enabled,
            tool_budget=tool_budget,
            max_rounds=max_rounds,
            tool_timeout_ms=tool_timeout_ms,
            entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
            semantic_refresh_enabled=semantic_refresh_enabled,
            auth_first_retrieval_enabled=auth_first_retrieval_enabled,
            auth_lookup_enabled=auth_lookup_enabled,
            enable_recon=enable_recon,
            recon_top_k=recon_top_k,
            recon_pick_strategy=recon_pick_strategy,
        )
        items.append({"file": str(fp), "payload": payload})
    return {
        "mode": "multi_file_scan",
        "count": len(items),
        "items": items,
    }


def _build_recon_selected_entry(handoff: Dict[str, Any]) -> Dict[str, Any]:
    line_range = handoff.get("selected_line_range", [1, 1]) or [1, 1]
    line_start = int(line_range[0]) if len(line_range) >= 1 else 1
    line_end = int(line_range[1]) if len(line_range) >= 2 else line_start
    return {
        "symbol": str(handoff.get("selected_entry_symbol", "")),
        "file_path": str(handoff.get("selected_entry_file", "")),
        "line_start": line_start,
        "line_end": line_end,
        "snippet": str(handoff.get("selected_entry_snippet", "")),
    }


def _invoke_with_optional_handoff(
    entry_symbol: str,
    snippets: List[Dict[str, Any]],
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    knowledge_base_enabled: bool,
    tool_budget: int,
    max_rounds: int,
    tool_timeout_ms: int,
    entry_evidence_bootstrap_enabled: bool,
    semantic_refresh_enabled: bool,
    auth_first_retrieval_enabled: bool,
    auth_lookup_enabled: bool,
    unified_index_path: str,
    recon_handoff: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    return invoke_scan_graph(
        entry_symbol=entry_symbol,
        snippets=snippets,
        client=client,
        model=model,
        temperature=temperature,
        index_path=index_path,
        project_root=project_root,
        knowledge_base_enabled=knowledge_base_enabled,
        tool_budget=tool_budget,
        max_rounds=max_rounds,
        tool_timeout_ms=tool_timeout_ms,
        entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
        semantic_refresh_enabled=semantic_refresh_enabled,
        auth_first_retrieval_enabled=auth_first_retrieval_enabled,
        auth_lookup_enabled=auth_lookup_enabled,
        unified_index_path=unified_index_path,
        recon_context=(recon_handoff or {}).get("recon_context", {}),
        recon_selected_entry=_build_recon_selected_entry(recon_handoff or {}),
        upstream_context=(recon_handoff or {}).get("upstream_context", {}),
    )


def _scan_scope_with_recon_dispatch(
    target_path: Path,
    is_dir: bool,
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    knowledge_base_enabled: bool,
    tool_budget: int,
    max_rounds: int,
    tool_timeout_ms: int,
    entry_evidence_bootstrap_enabled: bool,
    semantic_refresh_enabled: bool,
    auth_first_retrieval_enabled: bool,
    auth_lookup_enabled: bool,
    unified_index_path: str,
    recon_top_k: int,
    recon_pick_strategy: str,
    dispatch_limit: int,
) -> Dict[str, Any]:
    recon_context = run_recon(
        project_root=project_root,
        index_path=index_path,
        entry_symbol="",
        file_path=None if is_dir else target_path,
        top_k=max(1, max(recon_top_k, dispatch_limit)),
    )
    raw_candidates = recon_context.get("entry_candidates", []) if isinstance(recon_context, dict) else []
    candidates = [x for x in raw_candidates if isinstance(x, dict)]
    if is_dir:
        scope = str(target_path.resolve()).lower()
        scoped: List[Dict[str, Any]] = []
        for item in candidates:
            fp = str(item.get("file_path", ""))
            try:
                rp = str(Path(fp).resolve()).lower()
            except Exception:
                rp = fp.lower()
            if rp.startswith(scope):
                scoped.append(item)
        candidates = scoped
    selected_candidates = candidates[: max(1, dispatch_limit)]
    if not selected_candidates:
        if is_dir:
            return {"target": str(target_path), "mode": "recon_entry_dispatch", "count": 0, "items": [], "recon_context": recon_context}
        return _scan_single_file(
            target_path,
            client,
            model,
            temperature,
            index_path,
            project_root,
            knowledge_base_enabled=knowledge_base_enabled,
            tool_budget=tool_budget,
            max_rounds=max_rounds,
            tool_timeout_ms=tool_timeout_ms,
            entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
            semantic_refresh_enabled=semantic_refresh_enabled,
            auth_first_retrieval_enabled=auth_first_retrieval_enabled,
            auth_lookup_enabled=auth_lookup_enabled,
            unified_index_path=unified_index_path,
            enable_recon=False,
            recon_top_k=recon_top_k,
            recon_pick_strategy=recon_pick_strategy,
        )
    items: List[Dict[str, Any]] = []
    for candidate in selected_candidates:
        symbol = str(candidate.get("symbol", "")).strip()
        if not symbol:
            continue
        handoff = build_recon_handoff(
            project_root=project_root,
            index_path=index_path,
            entry_symbol=symbol,
            file_path=None if is_dir else target_path,
            top_k=max(1, recon_top_k),
            pick_strategy=recon_pick_strategy,
            task_budget={"max_rounds": max_rounds, "tool_budget": tool_budget},
        )
        handoff["selected_entry_symbol"] = symbol
        handoff["selected_entry_file"] = str(candidate.get("file_path", handoff.get("selected_entry_file", "")))
        handoff["selected_line_range"] = [
            int(candidate.get("line_start", 1) or 1),
            int(candidate.get("line_end", candidate.get("line_start", 1) or 1) or 1),
        ]
        candidate_snippet = str(candidate.get("snippet", ""))
        handoff["selected_entry_snippet"] = candidate_snippet
        snippets = (
            []
            if entry_evidence_bootstrap_enabled
            else [
                {
                    "file": str(candidate.get("file_path", "")),
                    "symbol": symbol,
                    "snippet": candidate_snippet,
                }
            ]
        )
        result = _invoke_with_optional_handoff(
            entry_symbol=symbol,
            snippets=snippets,
            client=client,
            model=model,
            temperature=temperature,
            index_path=index_path,
            project_root=project_root,
            knowledge_base_enabled=knowledge_base_enabled,
            tool_budget=tool_budget,
            max_rounds=max_rounds,
            tool_timeout_ms=tool_timeout_ms,
            entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
            semantic_refresh_enabled=semantic_refresh_enabled,
            auth_first_retrieval_enabled=auth_first_retrieval_enabled,
            auth_lookup_enabled=auth_lookup_enabled,
            unified_index_path=unified_index_path,
            recon_handoff=handoff,
        )
        items.append(
            {
                "entry_symbol": symbol,
                "entry_file": str(candidate.get("file_path", "")),
                "risk_score": float(candidate.get("risk_score", 0.0)),
                "reason_tags": candidate.get("reason_tags", []),
                "result": result,
            }
        )
    return {
        "target": str(target_path),
        "mode": "recon_entry_dispatch",
        "count": len(items),
        "items": items,
        "recon_context": recon_context,
    }


def _scan_single_file(
    file_path: Path,
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    unified_index_path: str = "",
    enable_recon: bool = False,
    recon_top_k: int = 5,
    recon_pick_strategy: str = "top1",
) -> Dict[str, Any]:
    if enable_recon:
        return _scan_scope_with_recon_dispatch(
            target_path=file_path,
            is_dir=False,
            client=client,
            model=model,
            temperature=temperature,
            index_path=index_path,
            project_root=project_root,
            knowledge_base_enabled=knowledge_base_enabled,
            tool_budget=tool_budget,
            max_rounds=max_rounds,
            tool_timeout_ms=tool_timeout_ms,
            entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
            semantic_refresh_enabled=semantic_refresh_enabled,
            auth_first_retrieval_enabled=auth_first_retrieval_enabled,
            auth_lookup_enabled=auth_lookup_enabled,
            unified_index_path=unified_index_path,
            recon_top_k=recon_top_k,
            recon_pick_strategy=recon_pick_strategy,
            dispatch_limit=max(1, recon_top_k),
        )
    content = file_path.read_text(encoding="utf-8")
    sample = [{"file": str(file_path), "symbol": file_path.stem, "snippet": content}]
    snippets = sample
    if entry_evidence_bootstrap_enabled:
        snippets = []
    result = _invoke_with_optional_handoff(
        entry_symbol=file_path.stem,
        snippets=snippets,
        client=client,
        model=model,
        temperature=temperature,
        index_path=index_path,
        project_root=project_root,
        knowledge_base_enabled=knowledge_base_enabled,
        tool_budget=tool_budget,
        max_rounds=max_rounds,
        tool_timeout_ms=tool_timeout_ms,
        entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
        semantic_refresh_enabled=semantic_refresh_enabled,
        auth_first_retrieval_enabled=auth_first_retrieval_enabled,
        auth_lookup_enabled=auth_lookup_enabled,
        unified_index_path=unified_index_path,
        recon_handoff=None,
    )
    return {"target": str(file_path), "result": result}


def _scan_jsonl_sample(
    data_path: Path,
    sample_id: str,
    client: LLMClient,
    model: str,
    temperature: float,
    index_path: Path,
    project_root: Path,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    unified_index_path: str = "",
    enable_recon: bool = False,
    recon_top_k: int = 5,
    recon_pick_strategy: str = "top1",
) -> Dict[str, Any]:
    with data_path.open("r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row.get("id") == sample_id:
                snippets = row.get("code_snippets", [])
                if entry_evidence_bootstrap_enabled:
                    snippets = []
                entry_symbol = str(row.get("entry_symbol", ""))
                recon_handoff: Dict[str, Any] = {}
                if enable_recon:
                    recon_handoff = build_recon_handoff(
                        project_root=project_root,
                        index_path=index_path,
                        entry_symbol=entry_symbol,
                        file_path=None,
                        top_k=recon_top_k,
                        pick_strategy=recon_pick_strategy,
                        task_budget={"max_rounds": max_rounds, "tool_budget": tool_budget},
                    )
                    selected_symbol = str(recon_handoff.get("selected_entry_symbol", "")).strip()
                    if selected_symbol:
                        entry_symbol = selected_symbol
                result = invoke_scan_graph(
                    entry_symbol=entry_symbol,
                    snippets=snippets,
                    client=client,
                    model=model,
                    temperature=temperature,
                    index_path=index_path,
                    project_root=project_root,
                    knowledge_base_enabled=knowledge_base_enabled,
                    tool_budget=tool_budget,
                    max_rounds=max_rounds,
                    tool_timeout_ms=tool_timeout_ms,
                    entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
                    semantic_refresh_enabled=semantic_refresh_enabled,
                    auth_first_retrieval_enabled=auth_first_retrieval_enabled,
                    auth_lookup_enabled=auth_lookup_enabled,
                    unified_index_path=unified_index_path,
                    recon_context=recon_handoff.get("recon_context", {}) if recon_handoff else {},
                    recon_selected_entry={
                        "symbol": recon_handoff.get("selected_entry_symbol", ""),
                        "file_path": recon_handoff.get("selected_entry_file", ""),
                        "line_start": (recon_handoff.get("selected_line_range", [1, 1]) or [1, 1])[0],
                        "line_end": (recon_handoff.get("selected_line_range", [1, 1]) or [1, 1])[1],
                        "snippet": "",
                    }
                    if recon_handoff
                    else {},
                    upstream_context=recon_handoff.get("upstream_context", {}) if recon_handoff else {},
                )
                return {"target": sample_id, "result": result}
    raise ValueError(f"sample id not found: {sample_id}")


def _scan_directory(
    dir_path: Path,
    client: LLMClient,
    model: str,
    temperature: float,
    limit: int,
    index_path: Path,
    project_root: Path,
    knowledge_base_enabled: bool = True,
    tool_budget: int = 40,
    max_rounds: int = 40,
    tool_timeout_ms: int = 15000,
    entry_evidence_bootstrap_enabled: bool = True,
    semantic_refresh_enabled: bool = True,
    auth_first_retrieval_enabled: bool = True,
    auth_lookup_enabled: bool = True,
    unified_index_path: str = "",
    enable_recon: bool = False,
    recon_top_k: int = 5,
    recon_pick_strategy: str = "top1",
) -> Dict[str, Any]:
    if enable_recon:
        return _scan_scope_with_recon_dispatch(
            target_path=dir_path,
            is_dir=True,
            client=client,
            model=model,
            temperature=temperature,
            index_path=index_path,
            project_root=project_root,
            knowledge_base_enabled=knowledge_base_enabled,
            tool_budget=tool_budget,
            max_rounds=max_rounds,
            tool_timeout_ms=tool_timeout_ms,
            entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
            semantic_refresh_enabled=semantic_refresh_enabled,
            auth_first_retrieval_enabled=auth_first_retrieval_enabled,
            auth_lookup_enabled=auth_lookup_enabled,
            unified_index_path=unified_index_path,
            recon_top_k=recon_top_k,
            recon_pick_strategy=recon_pick_strategy,
            dispatch_limit=max(1, limit),
        )
    files = list(dir_path.rglob("*.java"))[:limit]
    outputs: List[Dict[str, Any]] = []
    for p in files:
        outputs.append(
            _scan_single_file(
                p,
                client,
                model,
                temperature,
                index_path,
                project_root,
                knowledge_base_enabled=knowledge_base_enabled,
                tool_budget=tool_budget,
                max_rounds=max_rounds,
                tool_timeout_ms=tool_timeout_ms,
                entry_evidence_bootstrap_enabled=entry_evidence_bootstrap_enabled,
                semantic_refresh_enabled=semantic_refresh_enabled,
                auth_first_retrieval_enabled=auth_first_retrieval_enabled,
                auth_lookup_enabled=auth_lookup_enabled,
                unified_index_path=unified_index_path,
                enable_recon=enable_recon,
                recon_top_k=recon_top_k,
                recon_pick_strategy=recon_pick_strategy,
            )
        )
    return {"target": str(dir_path), "count": len(outputs), "items": outputs}


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(prog="openguard", description="OpenGuard CLI")
    parser.add_argument("--provider", default=None)
    parser.add_argument("--default-ollama-url", dest="default_ollama_url", default="http://127.0.0.1:11434")
    parser.add_argument("--default-qwen-url", dest="default_qwen_url", default="https://dashscope.aliyuncs.com/compatible-mode/v1")
    parser.add_argument("--api-key", default="")
    parser.add_argument("--timeout-seconds", type=int, default=300)
    parser.add_argument("--llm-max-retries", type=int, default=5)
    parser.add_argument("--llm-retry-backoff-seconds", type=float, default=0.8)
    parser.add_argument("--default-model", dest="default_model", default="qwen3:8b")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="扫描代码并输出报告")
    scan.add_argument("--file", default="")
    scan.add_argument("--dir", default="")
    scan.add_argument("--files", default="")
    scan.add_argument("--files-file", default="")
    scan.add_argument("--data", default=str(_default_data_path()))
    scan.add_argument("--sample-id", default="")
    scan.add_argument("--provider", default=None)
    scan.add_argument("--ollama-url", default="")
    scan.add_argument("--qwen-url", default="")
    scan.add_argument("--api-key", default="")
    scan.add_argument("--timeout-seconds", type=int, default=0)
    scan.add_argument("--llm-max-retries", type=int, default=0)
    scan.add_argument("--llm-retry-backoff-seconds", type=float, default=-1.0)
    scan.add_argument("--model", default="")
    scan.add_argument("--temperature", type=float, default=0.1)
    scan.add_argument("--limit", type=int, default=5)
    scan.add_argument("--unified-index", default=str((Path.cwd() / ".openguard_unified_index.json").resolve()))
    scan.add_argument("--project-root", default=str(Path.cwd().resolve()))
    scan.add_argument("--output", default="")
    scan.add_argument("--disable-knowledge-base", action="store_true")
    scan.add_argument("--tool-budget", type=int, default=40)
    scan.add_argument("--max-rounds", type=int, default=40)
    scan.add_argument("--tool-timeout-ms", type=int, default=15000)
    scan.add_argument("--disable-entry-evidence-bootstrap", action="store_true")
    scan.add_argument("--disable-semantic-refresh", action="store_true")
    scan.add_argument("--disable-auth-first-retrieval", action="store_true")
    scan.add_argument("--disable-auth-lookup", action="store_true")
    scan.add_argument("--enable-recon", action="store_true")
    scan.add_argument("--recon-top-k", type=int, default=5)
    scan.add_argument("--recon-pick-strategy", default="top1")

    ev = sub.add_parser("eval", help="离线评测jsonl")
    ev.add_argument("--data", default=str(_default_data_path()))
    ev.add_argument("--provider", default=None)
    ev.add_argument("--ollama-url", default="")
    ev.add_argument("--qwen-url", default="")
    ev.add_argument("--api-key", default="")
    ev.add_argument("--timeout-seconds", type=int, default=0)
    ev.add_argument("--llm-max-retries", type=int, default=0)
    ev.add_argument("--llm-retry-backoff-seconds", type=float, default=-1.0)
    ev.add_argument("--model", default="")
    ev.add_argument("--temperature", type=float, default=0.1)
    ev.add_argument("--limit", type=int, default=0)
    ev.add_argument("--max-workers", type=int, default=16)
    ev.add_argument("--unified-index", default=str((Path.cwd() / ".openguard_unified_index.json").resolve()))
    ev.add_argument("--project-root", default=str(Path.cwd().resolve()))
    ev.add_argument("--max-retries", type=int, default=3)
    ev.add_argument("--output", default="")
    ev.add_argument("--disable-knowledge-base", action="store_true")
    ev.add_argument("--tool-budget", type=int, default=40)
    ev.add_argument("--max-rounds", type=int, default=40)
    ev.add_argument("--tool-timeout-ms", type=int, default=15000)
    ev.add_argument("--disable-entry-evidence-bootstrap", action="store_true")
    ev.add_argument("--use-sample-snippets", action="store_true")
    ev.add_argument("--entry-symbol", default="")
    ev.add_argument("--sample-id", default="")
    ev.add_argument("--disable-semantic-refresh", action="store_true")
    ev.add_argument("--disable-auth-first-retrieval", action="store_true")
    ev.add_argument("--disable-auth-lookup", action="store_true")
    ev.add_argument("--enable-recon", action="store_true")
    ev.add_argument("--recon-top-k", type=int, default=5)
    ev.add_argument("--recon-pick-strategy", default="top1")
    ev.add_argument("--scan-report", default="")
    ev.add_argument("--target-file", default="")
    ev.add_argument("--target-files", default="")
    ev.add_argument("--target-files-file", default="")

    idx = sub.add_parser("index", help="符号索引构建与检索")
    idx_sub = idx.add_subparsers(dest="index_cmd", required=True)

    idx_build = idx_sub.add_parser("build")
    idx_build.add_argument("--data", default=str(_default_data_path()))
    idx_build.add_argument("--project-root", default="")
    idx_build.add_argument("--lang", default="java")
    idx_build.add_argument("--output", default=str((Path.cwd() / ".openguard_unified_index.json").resolve()))

    idx_lookup = idx_sub.add_parser("lookup")
    idx_lookup.add_argument("query")
    idx_lookup.add_argument("--unified-index", default=str((Path.cwd() / ".openguard_unified_index.json").resolve()))
    idx_lookup.add_argument("--limit", type=int, default=20)

    idx_trace = idx_sub.add_parser("trace")
    idx_trace.add_argument("entry_symbol")
    idx_trace.add_argument("--hops", type=int, default=2)
    idx_trace.add_argument("--unified-index", default=str((Path.cwd() / ".openguard_unified_index.json").resolve()))
    idx_trace.add_argument("--top-k", type=int, default=3)

    args = parser.parse_args()
    # Override with env settings
    runtime_provider = settings.provider
    runtime_base_url = settings.base_url
    runtime_api_key = settings.api_key
    runtime_model = settings.default_model
    runtime_timeout_seconds = settings.timeout_seconds
    runtime_llm_max_retries = settings.llm_max_retries
    runtime_llm_retry_backoff_seconds = settings.llm_retry_backoff_seconds

    if args.command in {"scan", "eval"}:
        if args.provider:
            runtime_provider = args.provider
        if args.ollama_url:
            runtime_base_url = args.ollama_url
        if args.qwen_url:
            runtime_base_url = args.qwen_url
        if args.api_key:
            runtime_api_key = args.api_key
        if int(args.timeout_seconds) > 0:
            runtime_timeout_seconds = max(10, int(args.timeout_seconds))
        if int(args.llm_max_retries) > 0:
            runtime_llm_max_retries = max(1, int(args.llm_max_retries))
        if float(args.llm_retry_backoff_seconds) >= 0:
            runtime_llm_retry_backoff_seconds = max(0.0, float(args.llm_retry_backoff_seconds))
        if args.model:
            runtime_model = args.model
            
    client = build_client(
        provider=runtime_provider,
        base_url=runtime_base_url,
        api_key=runtime_api_key,
        timeout_seconds=runtime_timeout_seconds,
        max_retries=runtime_llm_max_retries,
        retry_backoff_seconds=runtime_llm_retry_backoff_seconds,
    )

    if args.command == "scan":
        runtime_unified = _resolve_path(args.unified_index)
        if not runtime_unified.exists():
            # Auto-build index if missing
            print(f"Index not found at {runtime_unified}, building now...")
            runtime_project_root = _resolve_path(args.project_root)
            build_index(runtime_project_root, runtime_unified, lang="java")
            
        runtime_project_root = _resolve_path(args.project_root)
        multi_files = _parse_multi_files_arg(args.files, args.files_file)
        if multi_files:
            payload = _scan_multiple_files(
                file_paths=multi_files,
                client=client,
                model=runtime_model,
                temperature=args.temperature,
                limit=args.limit,
                index_path=runtime_unified,
                project_root=runtime_project_root,
                knowledge_base_enabled=not args.disable_knowledge_base,
                tool_budget=args.tool_budget,
                max_rounds=args.max_rounds,
                tool_timeout_ms=args.tool_timeout_ms,
                entry_evidence_bootstrap_enabled=not args.disable_entry_evidence_bootstrap,
                semantic_refresh_enabled=not args.disable_semantic_refresh,
                auth_first_retrieval_enabled=not args.disable_auth_first_retrieval,
                auth_lookup_enabled=not args.disable_auth_lookup,
                unified_index_path=str(runtime_unified),
                enable_recon=bool(args.enable_recon),
                recon_top_k=max(1, int(args.recon_top_k)),
                recon_pick_strategy=str(args.recon_pick_strategy),
            )
        elif args.file:
            payload = _scan_single_file(
                _resolve_path(args.file),
                client,
                runtime_model,
                args.temperature,
                runtime_unified,
                runtime_project_root,
                knowledge_base_enabled=not args.disable_knowledge_base,
                tool_budget=args.tool_budget,
                max_rounds=args.max_rounds,
                tool_timeout_ms=args.tool_timeout_ms,
                entry_evidence_bootstrap_enabled=not args.disable_entry_evidence_bootstrap,
                semantic_refresh_enabled=not args.disable_semantic_refresh,
                auth_first_retrieval_enabled=not args.disable_auth_first_retrieval,
                auth_lookup_enabled=not args.disable_auth_lookup,
                unified_index_path=str(runtime_unified),
                enable_recon=bool(args.enable_recon),
                recon_top_k=max(1, int(args.recon_top_k)),
                recon_pick_strategy=str(args.recon_pick_strategy),
            )
        elif args.sample_id:
            payload = _scan_jsonl_sample(
                _resolve_path(args.data),
                args.sample_id,
                client,
                runtime_model,
                args.temperature,
                runtime_unified,
                runtime_project_root,
                knowledge_base_enabled=not args.disable_knowledge_base,
                tool_budget=args.tool_budget,
                max_rounds=args.max_rounds,
                tool_timeout_ms=args.tool_timeout_ms,
                entry_evidence_bootstrap_enabled=not args.disable_entry_evidence_bootstrap,
                semantic_refresh_enabled=not args.disable_semantic_refresh,
                auth_first_retrieval_enabled=not args.disable_auth_first_retrieval,
                auth_lookup_enabled=not args.disable_auth_lookup,
                unified_index_path=str(runtime_unified),
                enable_recon=bool(args.enable_recon),
                recon_top_k=max(1, int(args.recon_top_k)),
                recon_pick_strategy=str(args.recon_pick_strategy),
            )
        elif args.dir:
            payload = _scan_directory(
                _resolve_path(args.dir),
                client,
                runtime_model,
                args.temperature,
                args.limit,
                runtime_unified,
                runtime_project_root,
                knowledge_base_enabled=not args.disable_knowledge_base,
                tool_budget=args.tool_budget,
                max_rounds=args.max_rounds,
                tool_timeout_ms=args.tool_timeout_ms,
                entry_evidence_bootstrap_enabled=not args.disable_entry_evidence_bootstrap,
                semantic_refresh_enabled=not args.disable_semantic_refresh,
                auth_first_retrieval_enabled=not args.disable_auth_first_retrieval,
                auth_lookup_enabled=not args.disable_auth_lookup,
                unified_index_path=str(runtime_unified),
                enable_recon=bool(args.enable_recon),
                recon_top_k=max(1, int(args.recon_top_k)),
                recon_pick_strategy=str(args.recon_pick_strategy),
            )
        else:
            raise ValueError("scan 至少需要 --file / --dir / --sample-id / --files / --files-file 之一")
        payload["meta"] = {
            "provider": runtime_provider,
            "model": runtime_model,
            "base_url": runtime_base_url,
            "project_root": str(runtime_project_root),
            "retrieval_strategy": "ue21",
            "rule_strategy": "r4",
            "unified_index": str(runtime_unified),
            "time": datetime.now().isoformat(timespec="seconds"),
        }
        if args.output:
            out = _resolve_path(args.output)
            _write_json(out, payload)
            print(f"scan report saved: {out}")
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    if args.command == "eval":
        if str(args.scan_report).strip():
            targets = _parse_target_files_arg(args.target_files, args.target_files_file)
            if targets:
                raise NotImplementedError('eval command removed')(
                    scan_report_path=_resolve_path(args.scan_report),
                    gold_data_path=_resolve_path(args.data),
                    target_files=targets,
                )
            else:
                if not str(args.target_file).strip():
                    raise ValueError("使用 --scan-report 时必须提供 --target-file 或 --target-files-file")
                raise NotImplementedError('eval command removed')(
                    scan_report_path=_resolve_path(args.scan_report),
                    gold_data_path=_resolve_path(args.data),
                    target_file=str(args.target_file),
                )
        else:
            raise NotImplementedError('eval command removed')(
                data_path=_resolve_path(args.data),
                client=client,
                model=runtime_model,
                limit=args.limit,
                temperature=args.temperature,
                project_root=_resolve_path(args.project_root),
                max_retries=args.max_retries,
                max_workers=max(1, int(args.max_workers)),
                knowledge_base_enabled=not args.disable_knowledge_base,
                tool_budget=args.tool_budget,
                max_rounds=args.max_rounds,
                tool_timeout_ms=args.tool_timeout_ms,
                entry_evidence_bootstrap_enabled=not args.disable_entry_evidence_bootstrap,
                use_sample_snippets=bool(args.use_sample_snippets),
                entry_symbol_filter=args.entry_symbol,
                sample_id_filter=args.sample_id,
                semantic_refresh_enabled=not args.disable_semantic_refresh,
                auth_first_retrieval_enabled=not args.disable_auth_first_retrieval,
                auth_lookup_enabled=not args.disable_auth_lookup,
                unified_index_path=str(_resolve_path(args.unified_index)),
                enable_recon=bool(args.enable_recon),
                recon_top_k=max(1, int(args.recon_top_k)),
                recon_pick_strategy=str(args.recon_pick_strategy),
            )
        report["meta"] = {
            "provider": runtime_provider,
            "model": runtime_model,
            "base_url": runtime_base_url,
            "retrieval_strategy": "ue21",
            "rule_strategy": "r4",
            "unified_index": str(_resolve_path(args.unified_index)),
            "time": datetime.now().isoformat(timespec="seconds"),
        }
        summary = report["summary"]
        if isinstance(summary, dict) and "micro" in summary and "macro" in summary:
            micro = summary.get("micro", {})
            macro = summary.get("macro", {})
            print(
                "files={files} micro_f1={micro_f1} micro_precision={micro_precision} micro_recall={micro_recall} macro_f1={macro_f1}".format(
                    files=summary.get("file_count", 0),
                    micro_f1=micro.get("f1", 0.0),
                    micro_precision=micro.get("precision", 0.0),
                    micro_recall=micro.get("recall", 0.0),
                    macro_f1=macro.get("f1", 0.0),
                )
            )
        else:
            print(
                "count={count} accuracy={accuracy} precision={precision} recall={recall} f1={f1}".format(
                    **summary
                )
            )
        if args.output:
            out = _resolve_path(args.output)
            _write_json(out, report)
            print(f"eval report saved: {out}")
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    if args.command == "index":
        if args.index_cmd == "build":
            if args.project_root:
                source = _resolve_path(args.project_root)
            else:
                source = _resolve_path(args.data)
            payload = build_index(source, _resolve_path(args.output), lang=args.lang)
            print(
                json.dumps(
                    {
                        "unified_index": str(_resolve_path(args.output)),
                        "source_root": payload.get("source_root", str(source)),
                        "lang": payload.get("lang", args.lang),
                        "symbol_count": payload.get("symbol_count", 0),
                        "callsite_count": payload.get("callsite_count", 0),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return
        if args.index_cmd == "lookup":
            items = lookup(_resolve_path(args.unified_index), args.query, limit=args.limit)
            print(json.dumps({"query": args.query, "matches": items}, ensure_ascii=False, indent=2))
            return
        if args.index_cmd == "trace":
            paths = trace(
                _resolve_path(args.unified_index),
                args.entry_symbol,
                hops=max(1, int(args.hops)),
                top_k=max(1, int(args.top_k)),
            )
            print(
                json.dumps(
                    {
                        "entry_symbol": args.entry_symbol,
                        "hops": max(1, int(args.hops)),
                        "paths": paths,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return


if __name__ == "__main__":
    main()