from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from .retriever import _sparse_hash_vector, _tokenize, hybrid_retrieve

_RUNTIME_CACHE: Dict[str, Dict[str, Any]] = {}


def _extract_fact_hits(snippet: str) -> Dict[str, Any]:
    low = str(snippet or "").lower()
    fact_types: List[str] = []
    anchors: List[str] = []
    details: Dict[str, Any] = {}
    keyword_map = {
        "authn_guard": ["authenticate(", "login", "jwt", "token", "securitycontext", "session"],
        "authz_guard": ["preauthorize", "secured", "hasrole", "permission", "requirerole", "checkpermission", "deny", "forbidden"],
        "ownership_compare": ["equals(", "getuserid(", "owner", "resourceid", "userid", "subjectid"],
        "resource_access": ["findbyid(", "select", "query", "load", "get(", "list"],
        "sink_write": ["update(", "save(", "delete(", "remove(", "insert(", "grant(", "setrole("],
        "pre_auth_allow": ["chain.dofilter(", "startswith(", "header", "user-agent", "cookie"],
    }
    for key, patterns in keyword_map.items():
        hits = [p for p in patterns if p in low]
        if hits:
            fact_types.append(key)
            anchors.extend(hits[:3])
            details[key] = hits[:6]
    return {
        "fact_types": sorted(set(fact_types)),
        "anchors": sorted(set(anchors))[:24],
        "details": details,
    }


def _build_chunks_from_unified_meta(project_root: Path, unified_index: Dict[str, Any]) -> List[Dict[str, Any]]:
    chunks_meta = unified_index.get("chunks_meta", []) if isinstance(unified_index.get("chunks_meta", []), list) else []
    file_cache: Dict[str, List[str]] = {}
    chunks: List[Dict[str, Any]] = []
    for item in chunks_meta:
        if not isinstance(item, dict):
            continue
        file_rel = str(item.get("file_rel", "")).strip()
        start_line = int(item.get("line_start", 0))
        end_line = int(item.get("line_end", 0))
        if not file_rel or start_line <= 0 or end_line <= 0:
            continue
        file_abs = (project_root / file_rel).resolve()
        key = str(file_abs)
        if key not in file_cache:
            try:
                file_cache[key] = file_abs.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                file_cache[key] = []
        lines = file_cache.get(key, [])
        snippet = "\n".join(lines[start_line - 1 : end_line]) if lines else ""
        fact_info = _extract_fact_hits(snippet)
        tokens = _tokenize(snippet)
        chunks.append(
            {
                "chunk_id": str(item.get("idx", "")),
                "file_rel": file_rel,
                "file_abs": str(file_abs),
                "line_start": start_line,
                "line_end": end_line,
                "symbol_id": str(item.get("symbol_id", "")),
                "name": str(item.get("symbol_id", "")),
                "signature": "",
                "content": snippet,
                "fact_types": [str(x) for x in item.get("fact_types", [])] if item.get("fact_types") else [str(x) for x in fact_info.get("fact_types", [])],
                "fact_anchors": [str(x) for x in item.get("fact_anchors", [])] if item.get("fact_anchors") else [str(x) for x in fact_info.get("anchors", [])],
                "fact_details": dict(fact_info.get("details", {})) if isinstance(fact_info.get("details", {}), dict) else {},
                "token_counter": Counter(tokens),
                "vector": _sparse_hash_vector(tokens),
            }
        )
    return chunks


def build_chunks_from_unified_meta(project_root: Path, unified_index: Dict[str, Any]) -> List[Dict[str, Any]]:
    return _build_chunks_from_unified_meta(project_root=project_root, unified_index=unified_index)


def _normalize_file(path: str) -> str:
    return str(path or "").replace("\\", "/").strip().lower()


def _normalize_symbol_text(text: str) -> str:
    return re.sub(r"\s+", "", str(text or "").strip().lower())


def _chunk_hit_key(c: Dict[str, Any]) -> str:
    return f"{_normalize_file(str(c.get('file_rel', '')))}|{_normalize_symbol_text(str(c.get('symbol_id', '')))}|{int(c.get('line_start', 0))}-{int(c.get('line_end', 0))}"


def _runtime_hit_key(file_rel: str, symbol_id: str, line_start: int, line_end: int) -> str:
    return f"{_normalize_file(file_rel)}|{_normalize_symbol_text(symbol_id)}|{int(line_start)}-{int(line_end)}"


def _build_chunk_relation_graph_v21(chunks: List[Dict[str, Any]], unified_index: Dict[str, Any]) -> Dict[str, Any]:
    adj: Dict[int, List[tuple[int, float, str]]] = {}
    key_to_idx: Dict[str, int] = {}
    by_file: Dict[str, List[int]] = {}
    by_symbol: Dict[str, List[int]] = {}
    symbol_suffix_map: Dict[str, List[int]] = {}
    for idx, c in enumerate(chunks):
        key = _chunk_hit_key(c)
        key_to_idx[key] = idx
        fk = _normalize_file(str(c.get("file_rel", "")))
        sid = _normalize_symbol_text(str(c.get("symbol_id", "")))
        if fk:
            by_file.setdefault(fk, []).append(idx)
        if sid:
            by_symbol.setdefault(sid, []).append(idx)
            tail = sid.split("#", 1)[-1].split("(", 1)[0] if "#" in sid else sid.split(".")[-1].split("(", 1)[0]
            tail = _normalize_symbol_text(tail)
            if tail:
                symbol_suffix_map.setdefault(tail, []).append(idx)
    for fk in list(by_file.keys()):
        by_file[fk].sort(key=lambda i: (int(chunks[i].get("line_start", 0)), int(chunks[i].get("line_end", 0))))

    def add_edge(i: int, j: int, w: float, tag: str) -> None:
        if i == j:
            return
        adj.setdefault(i, []).append((j, float(max(0.0, min(1.0, w))), tag))

    callsites = unified_index.get("callsites", []) if isinstance(unified_index.get("callsites", []), list) else []
    for cs in callsites[:120000]:
        if not isinstance(cs, dict):
            continue
        file_key = _normalize_file(str(cs.get("file", "")))
        if not file_key:
            continue
        ids = by_file.get(file_key, [])
        if not ids:
            continue
        line = int(cs.get("line", 0))
        arity = int(cs.get("arity", 0))
        callee = _normalize_symbol_text(str(cs.get("callee_name", "")))
        center_pos = 0
        center_dist = 10**9
        for pos, i in enumerate(ids):
            ls = int(chunks[i].get("line_start", 0))
            le = int(chunks[i].get("line_end", 0))
            dist = 0 if ls <= line <= le else min(abs(ls - line), abs(le - line))
            if dist < center_dist:
                center_dist = dist
                center_pos = pos
        if center_dist > 120:
            continue
        local_ids = ids[max(0, center_pos - 3) : min(len(ids), center_pos + 4)]
        for p, i in enumerate(local_ids):
            if p + 1 < len(local_ids):
                j = local_ids[p + 1]
                add_edge(i, j, 0.72, "cfg_next")
                add_edge(j, i, 0.40, "cfg_prev")
            snippet = str(chunks[i].get("content", "")).lower()
            if re.search(r"\bif\s*\(|\bswitch\s*\(", snippet) and p + 2 < len(local_ids):
                add_edge(i, local_ids[p + 2], 0.66, "cfg_branch")
            if re.search(r"\breturn\b|\bthrow\b", snippet):
                add_edge(i, local_ids[-1], 0.32, "cfg_exit")
        caller_sid = _normalize_symbol_text(str(cs.get("caller_symbol_id", "")))
        caller_nodes = by_symbol.get(caller_sid, [])[:4] if caller_sid else []
        if not caller_nodes:
            caller_nodes = local_ids[:2]
        callee_nodes = by_symbol.get(callee, [])[:6] if callee else []
        if not callee_nodes and callee:
            callee_nodes = symbol_suffix_map.get(callee, [])[:6]
        if not callee_nodes:
            callee_nodes = local_ids[-2:]
        for i in caller_nodes:
            for j in callee_nodes:
                add_edge(i, j, 0.88, "callsite_call")
                add_edge(j, i, 0.46, "callsite_back")
        if arity > 0 and caller_nodes and callee_nodes:
            pscore = min(1.0, 0.58 + 0.06 * min(4, arity))
            for i in caller_nodes[:4]:
                for j in callee_nodes[:8]:
                    add_edge(i, j, pscore, "param_flow")
    return {"adj": adj, "key_to_idx": key_to_idx, "idx_to_key": {v: k for k, v in key_to_idx.items()}}


def _relation_propagation_scores(
    *,
    graph: Dict[str, Any],
    seed_keys: List[str],
    seed_scores: Dict[str, float],
    depth_limit: int = 2,
) -> Dict[str, float]:
    adj = graph.get("adj", {}) if isinstance(graph.get("adj", {}), dict) else {}
    key_to_idx = graph.get("key_to_idx", {}) if isinstance(graph.get("key_to_idx", {}), dict) else {}
    idx_to_key = graph.get("idx_to_key", {}) if isinstance(graph.get("idx_to_key", {}), dict) else {}
    frontier: List[tuple[int, int, float]] = []
    scores: Dict[int, float] = {}
    for key in seed_keys:
        idx = key_to_idx.get(key)
        if idx is None:
            continue
        base = float(seed_scores.get(key, 0.0))
        frontier.append((idx, 0, max(0.05, base)))
        scores[idx] = max(scores.get(idx, 0.0), max(0.05, base))
    while frontier:
        node, depth, strength = frontier.pop(0)
        if depth >= depth_limit:
            continue
        for nxt, w, _ in adj.get(node, [])[:16]:
            ns = float(max(0.0, min(1.0, strength * w)))
            if ns <= scores.get(nxt, 0.0) + 1e-6:
                continue
            scores[nxt] = ns
            frontier.append((nxt, depth + 1, ns))
    out: Dict[str, float] = {}
    for idx, val in scores.items():
        key = str(idx_to_key.get(idx, ""))
        if key:
            out[key] = float(val)
    return out


def _to_retriever_index(chunks: List[Dict[str, Any]]) -> Dict[str, Any]:
    retriever_chunks: List[Dict[str, Any]] = []
    for c in chunks:
        metadata = {
            "symbol_id": str(c.get("symbol_id", "")),
            "fact_types": [str(x) for x in c.get("fact_types", [])],
            "fact_anchors": [str(x) for x in c.get("fact_anchors", [])],
        }
        retriever_chunks.append(
            {
                "id": str(c.get("chunk_id", "")),
                "content": str(c.get("content", "")),
                "file_path": str(c.get("file_abs", "")),
                "chunk_type": "ue21",
                "line_start": int(c.get("line_start", 0)),
                "line_end": int(c.get("line_end", 0)),
                "name": str(c.get("name", "")),
                "signature": str(c.get("signature", "")),
                "security_indicators": [str(x) for x in c.get("fact_types", [])],
                "metadata": metadata,
            }
        )
    return {"chunks": retriever_chunks}


def load_retrieval(*, project_root: Path, unified_index_path: str) -> Dict[str, Any]:
    root = project_root.resolve()
    unified_path = Path(unified_index_path).expanduser().resolve() if str(unified_index_path).strip() else (root / ".openguard_unified_index.json").resolve()
    cache_key = f"{root}|{unified_path}"
    cached = _RUNTIME_CACHE.get(cache_key)
    if isinstance(cached, dict):
        return cached
    if not unified_path.exists():
        raise FileNotFoundError(f"unified-index not found: {unified_path}")
    unified_index = json.loads(unified_path.read_text(encoding="utf-8"))
    chunks = _build_chunks_from_unified_meta(project_root=root, unified_index=unified_index)
    retriever_index = _to_retriever_index(chunks)
    relation_graph_v21 = _build_chunk_relation_graph_v21(chunks=chunks, unified_index=unified_index)
    runtime = {"retriever_index": retriever_index, "relation_graph_v21": relation_graph_v21}
    _RUNTIME_CACHE[cache_key] = runtime
    return runtime


def _build_query_terms(entry_symbol: str) -> List[str]:
    base = str(entry_symbol or "").strip()
    parts: List[str] = [base] if base else []
    if "#" in base:
        cls, method = base.split("#", 1)
        parts.extend([cls.split(".")[-1], method.split("(", 1)[0]])
    parts.extend(
        [
            "auth",
            "authorize",
            "permission",
            "role",
            "guard",
            "owner",
            "resource",
            "userid",
            "session",
            "token",
            "update",
            "delete",
            "save",
        ]
    )
    return [x for x in parts if x]


def query_ue21(
    *,
    project_root: Path,
    entry_symbol: str,
    top_k: int,
    limit: int,
    unified_index_path: str,
    query_terms: List[str] | None = None,
    query_text: str = "",
    exclude_path_ids: List[str] | None = None,
) -> Dict[str, Any]:
    runtime = load_retrieval(
        project_root=project_root,
        unified_index_path=unified_index_path,
    )
    base_terms = _build_query_terms(entry_symbol)
    dynamic_terms = [str(x).strip() for x in (query_terms or []) if str(x).strip()]
    merged_terms: List[str] = []
    seen_terms = set()
    for term in base_terms + dynamic_terms:
        low = term.lower()
        if low in seen_terms:
            continue
        seen_terms.add(low)
        merged_terms.append(term)
    merged_query_text = str(query_text or "").strip() or " ".join(merged_terms)
    entry_norm = _normalize_symbol_text(entry_symbol)
    entry_class = ""
    entry_method = ""
    if "#" in entry_norm:
        entry_class = entry_norm.split("#", 1)[0].split(".")[-1]
        entry_method = entry_norm.split("#", 1)[1].split("(", 1)[0]
    excluded = {str(x).strip() for x in (exclude_path_ids or []) if str(x).strip()}
    candidate_top_k = max(int(top_k), int(limit) * 4, len(excluded) + int(limit))
    candidate_top_k = max(1, min(200, candidate_top_k))
    retrieved = hybrid_retrieve(
        index=runtime["retriever_index"],
        entry_symbol=entry_symbol,
        query_text=merged_query_text,
        top_k=candidate_top_k,
        filters={},
    )
    candidate_rows: List[Dict[str, Any]] = []
    seed_keys: List[str] = []
    seed_scores: Dict[str, float] = {}
    for item in retrieved:
        rec = item.to_dict()
        metadata = rec.get("metadata", {}) if isinstance(rec.get("metadata", {}), dict) else {}
        file_path = str(rec.get("file_path", ""))
        line_start = int(rec.get("line_start", 0))
        line_end = int(rec.get("line_end", 0))
        symbol_id = str(metadata.get("symbol_id", "")) or str(rec.get("name", ""))
        matched_features = [str(x) for x in metadata.get("matched_features", []) if str(x).strip()]
        try:
            file_rel = str(Path(file_path).resolve().relative_to(project_root.resolve())).replace("\\", "/")
        except Exception:
            file_rel = file_path.replace(str(project_root).replace("\\", "/"), "").lstrip("/\\")
        path_id = f"{file_rel}:{line_start}-{line_end}:{symbol_id}" if file_rel else ""
        if path_id and path_id in excluded:
            continue
        base_score = float(rec.get("score", 0.0))
        sid_norm = _normalize_symbol_text(symbol_id)
        name_norm = _normalize_symbol_text(str(rec.get("name", "")))
        file_norm = _normalize_file(file_rel)
        anchor_score = 0.0
        if sid_norm and entry_norm and (sid_norm == entry_norm or sid_norm.startswith(entry_norm + "(")):
            anchor_score += 1.0
        if entry_class and (entry_class in sid_norm or entry_class in name_norm or entry_class in file_norm):
            anchor_score += 0.6
        if entry_method and (entry_method in sid_norm or entry_method in name_norm):
            anchor_score += 0.5
        anchor_score = max(0.0, min(1.0, anchor_score / 1.8))
        base_score = max(base_score, min(1.0, 0.82 * base_score + 0.18 * anchor_score))
        key = _runtime_hit_key(file_rel=file_rel, symbol_id=symbol_id, line_start=line_start, line_end=line_end)
        seed_keys.append(key)
        seed_scores[key] = max(seed_scores.get(key, 0.0), base_score)
        candidate_rows.append(
            {
                "symbol_id": symbol_id,
                "file": file_path,
                "line_range": [line_start, line_end] if line_start > 0 and line_end >= line_start else [],
                "chunk_type": "ue21",
                "base_score": base_score,
                "matched_features": matched_features,
                "snippet": str(rec.get("content", ""))[:1600],
                "path_id": path_id,
                "runtime_hit_key": key,
            }
        )
    if entry_norm:
        existing = {str(x.get("runtime_hit_key", "")).strip() for x in candidate_rows}
        for ch in runtime.get("retriever_index", {}).get("chunks", []):
            if not isinstance(ch, dict):
                continue
            meta = ch.get("metadata", {}) if isinstance(ch.get("metadata", {}), dict) else {}
            symbol_id = str(meta.get("symbol_id", "")) or str(ch.get("name", ""))
            sid_norm = _normalize_symbol_text(symbol_id)
            if not sid_norm or (entry_norm not in sid_norm and sid_norm not in entry_norm):
                continue
            file_path = str(ch.get("file_path", ""))
            line_start = int(ch.get("line_start", 0))
            line_end = int(ch.get("line_end", 0))
            try:
                file_rel = str(Path(file_path).resolve().relative_to(project_root.resolve())).replace("\\", "/")
            except Exception:
                file_rel = file_path.replace(str(project_root).replace("\\", "/"), "").lstrip("/\\")
            key = _runtime_hit_key(file_rel=file_rel, symbol_id=symbol_id, line_start=line_start, line_end=line_end)
            if key in existing:
                continue
            existing.add(key)
            candidate_rows.append(
                {
                    "symbol_id": symbol_id,
                    "file": file_path,
                    "line_range": [line_start, line_end] if line_start > 0 and line_end >= line_start else [],
                    "chunk_type": "ue21",
                    "base_score": 0.62,
                    "matched_features": [],
                    "snippet": str(ch.get("content", ""))[:1600],
                    "path_id": f"{file_rel}:{line_start}-{line_end}:{symbol_id}" if file_rel else "",
                    "runtime_hit_key": key,
                }
            )
            seed_keys.append(key)
            seed_scores[key] = max(seed_scores.get(key, 0.0), 0.62)
            if len(existing) >= candidate_top_k:
                break
    prop = _relation_propagation_scores(
        graph=runtime.get("relation_graph_v21", {}),
        seed_keys=seed_keys[: max(1, min(40, len(seed_keys)))],
        seed_scores=seed_scores,
        depth_limit=2,
    )
    reranked_rows: List[Dict[str, Any]] = []
    for row in candidate_rows:
        rel = float(prop.get(str(row.get("runtime_hit_key", "")), 0.0))
        base_score = float(row.get("base_score", 0.0))
        score = float(max(0.0, min(1.0, 0.66 * base_score + 0.34 * rel)))
        out = dict(row)
        out["score"] = round(score, 4)
        out["aux"] = {"strategy": "unified_semantic_fallback_v21", "relation_score_v21": round(rel, 4)}
        reranked_rows.append(out)
    reranked_rows.sort(key=lambda x: float(x.get("score", 0.0)), reverse=True)
    dedup: Dict[str, Dict[str, Any]] = {}
    for one in reranked_rows:
        k = str(one.get("path_id", "")).strip() or str(one.get("runtime_hit_key", "")).strip()
        if not k:
            continue
        old = dedup.get(k)
        if old is None or float(one.get("score", 0.0)) > float(old.get("score", 0.0)):
            dedup[k] = one
    hits = list(dedup.values())
    hits.sort(key=lambda x: float(x.get("score", 0.0)), reverse=True)
    hits = hits[: max(1, min(20, int(limit)))]
    all_features = sorted({f for h in hits for f in h.get("matched_features", [])})
    guard_feature_tokens = {"authz_signal", "object_binding_signal", "deny_flow_signal", "authn_signal", "guard"}
    guard_regex = re.compile(r"preauthorize|secured|hasrole|permission|forbidden|deny|@currentusername|checkpermission", re.I)
    sensitive_regex = re.compile(r"update\(|delete\(|save\(|reset\(|setrole\(|grant\(|salary|ssn|email", re.I)
    high_conf_guard = any(
        (
            float(h.get("score", 0.0)) >= 0.42
            and any(any(tok in str(feat).lower() for tok in guard_feature_tokens) for feat in h.get("matched_features", []))
        )
        or bool(guard_regex.search(str(h.get("snippet", ""))[:1800]))
        for h in hits
    )
    coverage_delta = {
        "has_auth_neighbor": bool(hits),
        "authz_impl_seen": high_conf_guard,
        "has_sensitive_neighbor": any(
            any(("sink" in str(feat).lower()) or ("write" in str(feat).lower()) for feat in h.get("matched_features", []))
            or bool(sensitive_regex.search(str(h.get("snippet", ""))[:1800]))
            for h in hits
        ),
        "high_conf_guard_hit": high_conf_guard,
        "high_conf_hit_count": len([h for h in hits if float(h.get("score", 0.0)) >= 0.6]),
        "avg_hit_score": round(sum(float(h.get("score", 0.0)) for h in hits) / max(1, len(hits)), 4),
        "path_ids": [str(h.get("path_id", "")) for h in hits if str(h.get("path_id", "")).strip()],
        "path_evidence_count": len([h for h in hits if str(h.get("path_id", "")).strip()]),
    }
    return {
        "entry_symbol": entry_symbol,
        "rag_hit_count": len(hits),
        "adopted_hits": len(hits),
        "hits": hits,
        "matched_features": all_features,
        "coverage_delta": coverage_delta,
        "metadata": {"strategy": "ue21"},
    }
