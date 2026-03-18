import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple

from openguard.infra.code_reader import CodeReader
from openguard.core.contracts import EntryCandidate, ReconContext, ReconToAnalysisHandoff, UpstreamContext, UpstreamEvidence
from openguard.infra.resolver import load_resolver

# ... (Logic from AccessGuard/accessguard/agents/recon_agent.py)

def _clip(text: str, limit: int = 1200) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _is_route_annotation(annotation: str) -> bool:
    token = annotation.strip()
    return token.startswith("@RequestMapping") or token.startswith("@GetMapping") or token.startswith("@PostMapping") or token.startswith("@PutMapping") or token.startswith("@DeleteMapping") or token.startswith("@PatchMapping")


def _risk_score(symbol: str, snippet: str, annotations: List[str], file_path: str) -> Tuple[float, List[str]]:
    score = 0.45
    tags: List[str] = []
    low = snippet.lower()
    f_low = file_path.lower()
    if "controller" in symbol.lower() or "controller" in f_low:
        score += 0.18
        tags.append("controller_entry")
    if "admin" in low or "admin" in f_low:
        score += 0.1
        tags.append("admin_surface")
    if any(_is_route_annotation(x) for x in annotations):
        score += 0.12
        tags.append("http_route")
    if any(x in low for x in ["delete(", "update(", "save(", "reset(", "setrole(", "setadmin("]):
        score += 0.12
        tags.append("sensitive_sink")
    if "@preauthorize" in low or "@secured" in low or "hasrole" in low:
        score -= 0.08
        tags.append("guard_hint")
    return max(0.05, min(score, 0.99)), tags


def _detect_frameworks(store: Any) -> Tuple[List[str], List[str]]:
    frameworks = set()
    auth_frameworks = set()
    for cls in getattr(store, "classes", []):
        imports = [str(x).lower() for x in getattr(cls, "imports", [])]
        class_name = str(getattr(cls, "class_name", "")).lower()
        if any("org.springframework" in x for x in imports) or "spring" in class_name:
            frameworks.add("Spring")
        if any("springframework.web" in x for x in imports):
            frameworks.add("Spring MVC")
        if any("springframework.security" in x for x in imports) or "security" in class_name:
            auth_frameworks.add("Spring Security")
        if "shiro" in class_name or any("apache.shiro" in x for x in imports):
            auth_frameworks.add("Apache Shiro")
    return sorted(frameworks), sorted(auth_frameworks)


def _defs_by_symbol(store: Any) -> Dict[str, Any]:
    return {str(x.symbol_id): x for x in getattr(store, "symbols", [])}


def _norm_path(text: str) -> str:
    return str(text or "").replace("\\", "/").lower().strip()


def _same_file_path(a: str, b: str) -> bool:
    na = _norm_path(a)
    nb = _norm_path(b)
    if not na or not nb:
        return False
    return na == nb or na.endswith("/" + nb) or nb.endswith("/" + na)


def _candidate_from_record(record: Dict[str, Any]) -> EntryCandidate:
    symbol = str(record.get("symbol_id", ""))
    file_path = str(record.get("file", ""))
    start_line = int(record.get("start_line", 1) or 1)
    end_line = int(record.get("end_line", start_line) or start_line)
    snippet = str(record.get("snippet", ""))
    annotations = [str(x) for x in record.get("annotations", [])] if isinstance(record.get("annotations", []), list) else []
    score, tags = _risk_score(symbol, snippet, annotations, file_path)
    return {
        "symbol": symbol,
        "file_path": file_path,
        "line_start": start_line,
        "line_end": max(start_line, end_line),
        "risk_score": round(score, 4),
        "reason_tags": tags,
        "snippet": snippet,
    }


def _route_hints_from_candidate(candidate: EntryCandidate) -> List[Dict[str, Any]]:
    hints: List[Dict[str, Any]] = []
    low = str(candidate.get("snippet", "")).lower()
    http_method = "ANY"
    if "@getmapping" in low:
        http_method = "GET"
    elif "@postmapping" in low:
        http_method = "POST"
    elif "@putmapping" in low:
        http_method = "PUT"
    elif "@deletemapping" in low:
        http_method = "DELETE"
    hints.append(
        {
            "method": http_method,
            "path_hint": "",
            "symbol": str(candidate.get("symbol", "")),
            "file_path": str(candidate.get("file_path", "")),
        }
    )
    return hints


def _evidence_from_symbol(
    item: Any,
    reader: CodeReader,
    evidence_type: str,
    relation: str,
    confidence: float,
    match_reason: str,
) -> UpstreamEvidence:
    file_path = str(getattr(item, "file", ""))
    start_line = int(getattr(item, "start_line", 1) or 1)
    end_line = int(getattr(item, "end_line", start_line) or start_line)
    snippet = reader.read_file_snippet(Path(file_path), start_line, min(end_line, start_line + 80), context_lines=1)
    return {
        "component": str(getattr(item, "symbol_id", "")),
        "type": evidence_type,
        "file_path": file_path,
        "line_range": [start_line, max(start_line, end_line)],
        "snippet": _clip(snippet, 1200),
        "relation": relation,
        "confidence": round(confidence, 3),
        "match_reason": match_reason,
    }


def _discover_upstream_context(resolver: Any, selected: EntryCandidate) -> UpstreamContext:
    store = getattr(resolver, "store", None)
    if store is None:
        return {
            "route_hints": _route_hints_from_candidate(selected),
            "filter_chain_candidates": [],
            "security_config_refs": [],
            "pre_auth_checks": [],
            "evidence_snippets": [],
        }
    reader = CodeReader()
    defs = _defs_by_symbol(store)
    filter_chain_candidates: List[UpstreamEvidence] = []
    security_config_refs: List[UpstreamEvidence] = []
    pre_auth_checks: List[UpstreamEvidence] = []
    upstream_callers: List[UpstreamEvidence] = []
    for symbol in getattr(store, "symbols", []):
        sid = str(getattr(symbol, "symbol_id", ""))
        low_sid = sid.lower()
        anns = [str(x).lower() for x in getattr(symbol, "annotations", [])]
        snippet = reader.read_file_snippet(
            Path(str(getattr(symbol, "file", ""))),
            int(getattr(symbol, "start_line", 1) or 1),
            int(getattr(symbol, "start_line", 1) or 1) + 80,
            context_lines=1,
        ).lower()
        if "securityfilterchain" in low_sid or "websecurityconfigureradapter" in low_sid:
            security_config_refs.append(
                _evidence_from_symbol(symbol, reader, "security_config", "upstream_guard_config", 0.86, "symbol_name_match")
            )
        elif "@enablewebsecurity" in " ".join(anns):
            security_config_refs.append(
                _evidence_from_symbol(symbol, reader, "security_config", "upstream_guard_config", 0.82, "annotation_match")
            )
        if "filter" in low_sid and ("dofilter" in low_sid or "onceperrequestfilter" in snippet):
            filter_chain_candidates.append(
                _evidence_from_symbol(symbol, reader, "filter_chain", "runs_before_controller", 0.8, "filter_signature_match")
            )
        if "interceptor" in low_sid or "prehandle" in low_sid:
            filter_chain_candidates.append(
                _evidence_from_symbol(symbol, reader, "interceptor", "runs_before_controller", 0.78, "interceptor_signature_match")
            )
        if "@preauthorize" in " ".join(anns) or "@secured" in " ".join(anns) or "@rolesallowed" in " ".join(anns):
            pre_auth_checks.append(
                _evidence_from_symbol(symbol, reader, "pre_auth_check", "method_guard", 0.84, "authorization_annotation_match")
            )
    method_name = str(selected.get("symbol", "")).split("#")[-1].split("(")[0].strip().lower()
    selected_params = str(selected.get("symbol", "")).split("(", 1)[-1].rstrip(")")
    selected_arity = len([x for x in selected_params.split(",") if x.strip()]) if selected_params else 0
    for callsite in getattr(store, "callsites", []):
        callee_name = str(getattr(callsite, "callee_name", "")).strip().lower()
        if not callee_name or callee_name != method_name:
            continue
        arity = int(getattr(callsite, "arity", -1))
        if selected_arity > 0 and arity >= 0 and arity != selected_arity:
            continue
        caller_symbol_id = str(getattr(callsite, "caller_symbol_id", ""))
        caller_def = defs.get(caller_symbol_id)
        if caller_def is None:
            continue
        upstream_callers.append(
            _evidence_from_symbol(caller_def, reader, "upstream_caller", "caller_may_reach_entry", 0.66, "callsite_name_arity_match")
        )
    merged: List[UpstreamEvidence] = []
    seen = set()
    for group in [filter_chain_candidates, security_config_refs, pre_auth_checks, upstream_callers]:
        for item in group:
            key = (item["component"], item["type"], item["file_path"], tuple(item["line_range"]))
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
    return {
        "route_hints": _route_hints_from_candidate(selected),
        "filter_chain_candidates": filter_chain_candidates[:8],
        "security_config_refs": security_config_refs[:8],
        "pre_auth_checks": pre_auth_checks[:8],
        "evidence_snippets": merged[:16],
    }


def run_recon(
    project_root: Path,
    index_path: Path,
    entry_symbol: str = "",
    file_path: Path | None = None,
    top_k: int = 5,
) -> ReconContext:
    errors: List[str] = []
    if not index_path.exists():
        return {
            "frameworks": [],
            "auth_frameworks": [],
            "entry_candidates": [],
            "risk_files_seed": [],
            "upstream_evidence": [],
            "confidence": 0.0,
            "errors": ["index_missing"],
        }
    try:
        resolver = load_resolver(unified_index_path=index_path)
    except Exception as exc:
        return {
            "frameworks": [],
            "auth_frameworks": [],
            "entry_candidates": [],
            "risk_files_seed": [],
            "upstream_evidence": [],
            "confidence": 0.0,
            "errors": [f"resolver_error:{str(exc)[:160]}"],
        }
    records: List[Dict[str, Any]] = []
    scoped_file = str(file_path.resolve()) if file_path else ""
    if entry_symbol.strip():
        records.extend(resolver.resolve_entry_symbol(entry_symbol.strip(), limit=max(6, top_k * 3)))
    elif scoped_file:
        store = getattr(resolver, "store", None)
        reader = CodeReader()
        for sym in getattr(store, "symbols", []):
            file_raw = str(getattr(sym, "file", ""))
            if not _same_file_path(file_raw, scoped_file):
                continue
            start_line = int(getattr(sym, "start_line", 1) or 1)
            end_line = int(getattr(sym, "end_line", 1) or 1)
            snippet = reader.read_file_snippet(
                Path(file_raw),
                start_line,
                min(end_line, start_line + 120),
                context_lines=0,
            )
            records.append(
                {
                    "symbol_id": str(getattr(sym, "symbol_id", "")),
                    "file": file_raw,
                    "start_line": start_line,
                    "end_line": end_line,
                    "annotations": list(getattr(sym, "annotations", []) or []),
                    "snippet": _clip(snippet, 2200),
                    "resolution_confidence": 1.0,
                }
            )
        if not records:
            name_query = Path(scoped_file).stem
            records.extend(resolver.lookup_symbol(name_query, limit=max(20, top_k * 6)))
    else:
        for query in ["Controller", "Resource", "Mapping"]:
            records.extend(resolver.lookup_symbol(query, limit=max(20, top_k * 6)))
    dedup_records: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        sid = str(rec.get("symbol_id", ""))
        fp = str(rec.get("file", ""))
        if not sid or not fp:
            continue
        if scoped_file and not _same_file_path(fp, scoped_file):
            continue
        prev = dedup_records.get(sid)
        if prev is None or float(rec.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
            dedup_records[sid] = rec
    candidates = [_candidate_from_record(x) for x in dedup_records.values()]
    candidates = sorted(candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)[: max(1, top_k)]
    frameworks, auth_frameworks = _detect_frameworks(getattr(resolver, "store", None))
    risk_files = sorted(set([str(x.get("file_path", "")) for x in candidates if str(x.get("file_path", ""))]))[:12]
    confidence = 0.0
    if candidates:
        confidence = round(sum(float(x.get("risk_score", 0.0)) for x in candidates) / len(candidates), 4)
    else:
        errors.append("no_entry_candidates")
    upstream_evidence: List[UpstreamEvidence] = []
    if candidates:
        upstream_context = _discover_upstream_context(resolver, candidates[0])
        upstream_evidence = upstream_context.get("evidence_snippets", [])
    return {
        "frameworks": frameworks,
        "auth_frameworks": auth_frameworks,
        "entry_candidates": candidates,
        "risk_files_seed": risk_files,
        "upstream_evidence": upstream_evidence,
        "confidence": confidence,
        "errors": errors,
    }


def build_recon_handoff(
    project_root: Path,
    index_path: Path,
    entry_symbol: str = "",
    file_path: Path | None = None,
    top_k: int = 5,
    pick_strategy: str = "top1",
    task_budget: Dict[str, Any] | None = None,
) -> ReconToAnalysisHandoff:
    recon_context = run_recon(
        project_root=project_root,
        index_path=index_path,
        entry_symbol=entry_symbol,
        file_path=file_path,
        top_k=max(1, int(top_k)),
    )
    candidates = recon_context.get("entry_candidates", [])
    selected = candidates[0] if candidates else {
        "symbol": entry_symbol,
        "file_path": str(file_path or ""),
        "line_start": 1,
        "line_end": 1,
        "risk_score": 0.0,
        "reason_tags": [],
        "snippet": "",
    }
    if pick_strategy.strip().lower() != "top1" and candidates:
        selected = candidates[0]
    upstream_context: UpstreamContext = {
        "route_hints": _route_hints_from_candidate(selected),
        "filter_chain_candidates": [],
        "security_config_refs": [],
        "pre_auth_checks": [],
        "evidence_snippets": list(recon_context.get("upstream_evidence", []))[:16],
    }
    for item in upstream_context["evidence_snippets"]:
        t = str(item.get("type", ""))
        if t in {"filter_chain", "interceptor"}:
            upstream_context["filter_chain_candidates"].append(item)
        elif t == "security_config":
            upstream_context["security_config_refs"].append(item)
        elif t == "pre_auth_check":
            upstream_context["pre_auth_checks"].append(item)
    return {
        "scan_id": str(uuid.uuid4()),
        "selected_entry_symbol": str(selected.get("symbol", "")),
        "selected_entry_file": str(selected.get("file_path", "")),
        "selected_line_range": [int(selected.get("line_start", 1)), int(selected.get("line_end", 1))],
        "recon_context": recon_context,
        "upstream_context": upstream_context,
        "budget_hint": task_budget or {},
    }
