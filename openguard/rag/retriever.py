from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, List, Tuple

from .types import ChunkType, RetrievalResult


def _tokenize(text: str) -> List[str]:
    raw = [x for x in re.findall(r"[A-Za-z_][A-Za-z0-9_]{1,63}", text.lower()) if x]
    expanded: List[str] = []
    for token in raw:
        expanded.append(token)
        expanded.extend([x for x in re.split(r"[_\W]+", token) if x])
        camel = re.sub(r"([a-z])([A-Z])", r"\1 \2", token).lower().split()
        expanded.extend([x for x in camel if x])
        if len(token) >= 6:
            expanded.append(token[:4])
            expanded.append(token[-4:])
    return [x for x in expanded if x]


def _jaccard(a: List[str], b: List[str]) -> float:
    aset = set(a)
    bset = set(b)
    if not aset or not bset:
        return 0.0
    return len(aset & bset) / len(aset | bset)


def _normalize_score(value: float) -> float:
    score = float(value)
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def _sparse_hash_vector(tokens: List[str], dim: int = 512) -> Dict[int, float]:
    vec: Dict[int, float] = {}
    counts = Counter(tokens)
    for token, freq in counts.items():
        idx = hash(token) % dim
        vec[idx] = vec.get(idx, 0.0) + float(freq)
        if len(token) >= 4:
            for i in range(len(token) - 2):
                tri = token[i : i + 3]
                tidx = hash(f"tri:{tri}") % dim
                vec[tidx] = vec.get(tidx, 0.0) + 0.3
    norm = sum(v * v for v in vec.values()) ** 0.5
    if norm <= 1e-8:
        return {}
    return {k: v / norm for k, v in vec.items()}


def _cosine_sparse(a: Dict[int, float], b: Dict[int, float]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    dot = 0.0
    for key, av in a.items():
        bv = b.get(key)
        if bv is not None:
            dot += av * bv
    return _normalize_score(dot)


def _semantic_profile(content: str, indicators: List[str], name: str = "", signature: str = "") -> Dict[str, float]:
    low = (content + "\n" + "\n".join(indicators) + "\n" + name + "\n" + signature).lower()
    tokens = _tokenize(low)
    stems = set(tokens)
    authn_stems = {"auth", "token", "session", "login", "principal", "credential", "identity"}
    authz_stems = {"permit", "permission", "role", "policy", "acl", "authorize", "deny", "forbid", "guard"}
    object_stems = {"owner", "resource", "account", "tenant", "subject", "object", "userid", "resourceid", "id"}
    sink_stems = {"create", "update", "delete", "remove", "write", "grant", "assign", "reset", "insert", "save"}
    pretrust_stems = {"header", "agent", "request", "client", "proxy", "cookie"}
    deny_flow = 1.0 if any(x in low for x in ["forbidden", "accessdenied", "httpstatus.forbidden", "deny("]) else 0.0
    compare_flow = 1.0 if any(x in low for x in ["equals(", "==", "!= ", "compare", "match", "contains("]) else 0.0
    authn_score = min(1.0, sum(1.0 for s in authn_stems if any(tok.startswith(s) for tok in stems)) / 3.0)
    authz_score = min(1.0, sum(1.0 for s in authz_stems if any(tok.startswith(s) for tok in stems)) / 3.0)
    object_score = min(1.0, sum(1.0 for s in object_stems if any(tok.startswith(s) for tok in stems)) / 4.0)
    sink_score = min(1.0, sum(1.0 for s in sink_stems if any(tok.startswith(s) for tok in stems)) / 3.0)
    pretrust_score = min(1.0, sum(1.0 for s in pretrust_stems if any(tok.startswith(s) for tok in stems)) / 3.0)
    return {
        "authn_signal": round(authn_score, 4),
        "authz_signal": round(authz_score, 4),
        "object_binding_signal": round(min(1.0, (object_score + compare_flow * 0.4)), 4),
        "sink_signal": round(sink_score, 4),
        "deny_flow_signal": round(deny_flow, 4),
        "pretrust_signal": round(pretrust_score, 4),
    }


def _infer_guard_features(content: str, indicators: List[str], name: str = "", signature: str = "") -> List[str]:
    profile = _semantic_profile(content, indicators, name=name, signature=signature)
    matched: List[str] = []
    if profile.get("authn_signal", 0.0) >= 0.4:
        matched.append("authn_signal")
    if profile.get("authz_signal", 0.0) >= 0.4:
        matched.append("authz_signal")
    if profile.get("object_binding_signal", 0.0) >= 0.45:
        matched.append("object_binding_signal")
    if profile.get("sink_signal", 0.0) >= 0.4:
        matched.append("sink_signal")
    if profile.get("deny_flow_signal", 0.0) >= 0.5:
        matched.append("deny_flow_signal")
    if profile.get("pretrust_signal", 0.0) >= 0.5:
        matched.append("pretrust_signal")
    return matched


def _security_feature_prior(content: str, indicators: List[str]) -> Tuple[float, List[str]]:
    matched = _infer_guard_features(content, indicators)
    if not matched:
        return 0.0, []
    score = 0.25
    if any(x in matched for x in ["authz_signal", "object_binding_signal", "deny_flow_signal"]):
        score += 0.35
    if any(x in matched for x in ["authn_signal", "sink_signal"]):
        score += 0.2
    if "object_binding_signal" in matched and "sink_signal" in matched:
        score += 0.12
    if "pretrust_signal" in matched and "deny_flow_signal" not in matched:
        score += 0.08
    if len(matched) >= 3:
        score += 0.15
    return _normalize_score(score), sorted(set(matched))


def _entry_scope_score(entry_symbol: str, chunk: Dict[str, Any], matched_features: List[str]) -> float:
    entry = str(entry_symbol or "").strip().lower()
    if not entry:
        return 0.0
    class_part = entry.split("#", 1)[0]
    class_name = class_part.split(".")[-1]
    package = ".".join(class_part.split(".")[:-1])
    package_path = package.replace(".", "/")
    symbol_id = str((chunk.get("metadata", {}) if isinstance(chunk.get("metadata", {}), dict) else {}).get("symbol_id", "")).lower()
    name = str(chunk.get("name", "")).lower()
    file_path = str(chunk.get("file_path", "")).lower()
    chunk_type = str(chunk.get("chunk_type", "")).lower()
    score = 0.0
    if symbol_id and (symbol_id == entry or symbol_id.startswith(entry + "(")):
        score += 0.35
    if class_name and (class_name.lower() in symbol_id or class_name.lower() in name or class_name.lower() in file_path):
        score += 0.2
    if package_path and package_path in file_path:
        score += 0.15
    if chunk_type in {"method", "class"}:
        score += 0.08
    if "interceptor" in file_path and not any(x in matched_features for x in ["object_binding_signal", "pretrust_signal", "deny_flow_signal"]):
        score -= 0.12
    return _normalize_score(score)


def _match_filters(chunk: Dict[str, Any], filters: Dict[str, Any] | None) -> bool:
    if not isinstance(filters, dict):
        return True
    if filters.get("chunk_type"):
        t = str(chunk.get("chunk_type", "")).lower()
        if t != str(filters.get("chunk_type", "")).lower():
            return False
    if filters.get("file_path_contains"):
        if str(filters.get("file_path_contains", "")).lower() not in str(chunk.get("file_path", "")).lower():
            return False
    return True


def hybrid_retrieve(
    index: Dict[str, Any],
    entry_symbol: str,
    query_text: str,
    top_k: int = 8,
    filters: Dict[str, Any] | None = None,
) -> list[RetrievalResult]:
    chunks = index.get("chunks", []) if isinstance(index, dict) else []
    query = " ".join([entry_symbol or "", query_text or ""]).strip()
    query_tokens = _tokenize(query)
    ranked: List[RetrievalResult] = []
    query_vec = _sparse_hash_vector(query_tokens)
    for item in chunks:
        if not isinstance(item, dict):
            continue
        if not _match_filters(item, filters):
            continue
        content = str(item.get("content", ""))
        chunk_tokens = _tokenize(content)
        lexical = _jaccard(query_tokens, chunk_tokens)
        chunk_vec = _sparse_hash_vector(chunk_tokens)
        semantic = _cosine_sparse(query_vec, chunk_vec)
        indicators = [str(x) for x in item.get("security_indicators", [])]
        feature_prior, matched_features = _security_feature_prior(content, indicators)
        scope_score = _entry_scope_score(entry_symbol, item, matched_features)
        score = 0.25 * lexical + 0.35 * semantic + 0.25 * feature_prior + 0.15 * scope_score
        if score <= 0:
            continue
        chunk_type_raw = str(item.get("chunk_type", ChunkType.UNKNOWN.value)).lower()
        if chunk_type_raw in {x.value for x in ChunkType}:
            chunk_type = ChunkType(chunk_type_raw)
        else:
            chunk_type = ChunkType.UNKNOWN
        metadata = dict(item.get("metadata", {})) if isinstance(item.get("metadata", {}), dict) else {}
        metadata["matched_features"] = matched_features
        metadata["lexical_score"] = round(lexical, 4)
        metadata["semantic_score"] = round(semantic, 4)
        metadata["security_feature_prior"] = round(feature_prior, 4)
        metadata["scope_score"] = round(scope_score, 4)
        ranked.append(
            RetrievalResult(
                chunk_id=str(item.get("id", "")),
                content=content,
                file_path=str(item.get("file_path", "")),
                chunk_type=chunk_type,
                line_start=int(item.get("line_start", 0)),
                line_end=int(item.get("line_end", 0)),
                score=_normalize_score(score),
                name=str(item.get("name", "")),
                signature=str(item.get("signature", "")),
                security_indicators=indicators,
                metadata=metadata,
            )
        )
    ranked.sort(key=lambda x: x.score, reverse=True)
    return ranked[: max(1, int(top_k))]
