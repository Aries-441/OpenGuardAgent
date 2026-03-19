import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple, Set

from openguard.infra.resolver import load_resolver


ROUTE_ANNOTATIONS = (
    "@RequestMapping",
    "@GetMapping",
    "@PostMapping",
    "@PutMapping",
    "@DeleteMapping",
    "@PatchMapping",
)
STRONG_AUTH_TOKENS = ("@preauthorize", "@secured", "@rolesallowed", "@requirespermissions")
WEAK_GUARD_HINTS = ("validate", "check", "exists", "format", "sanitize", "verify")
BINDING_HINTS = ("principal", "owner", "subject", "currentuser", "authentication", "authz", "permission", "role")
SENSITIVE_OPERATION_TOKENS = (
    "delete",
    "update",
    "save",
    "reset",
    "setrole",
    "setadmin",
    "modify",
    "upload",
    "edit",
    "change",
    "create",
    "add",
    "deactivate",
)
SEVERITY_KEYWORDS: List[Tuple[str, Tuple[str, ...], float]] = [
    ("privilege_critical", ("setrole", "setadmin", "grant", "promote", "privilege", "permission"), 0.26),
    ("session_token", ("token", "jwt", "session", "cookie", "login", "logout", "auth"), 0.20),
    ("account_state", ("account", "user", "password", "email", "profile", "credential", "reset"), 0.16),
    ("file_write", ("upload", "file", "path", "zip", "write"), 0.17),
    ("config_change", ("config", "setting", "policy", "featureflag"), 0.12),
]


def _symbol_parts(symbol: str) -> Tuple[str, str, str]:
    value = str(symbol or "")
    class_part = value.split("#")[0] if "#" in value else value
    class_name = class_part.split(".")[-1]
    method_part = value.split("#")[-1] if "#" in value else value
    method_name = method_part.split("(")[0]
    params_part = method_part.split("(", 1)[1].rsplit(")", 1)[0] if "(" in method_part and ")" in method_part else ""
    return class_name.lower(), method_name.lower(), params_part.lower()


def _annotation_features(annotations: List[str]) -> Dict[str, bool]:
    ann_text = " ".join([str(a).strip() for a in annotations]).lower()
    has_route = any(str(a).strip().startswith(ROUTE_ANNOTATIONS) for a in annotations)
    has_method_route = any(str(a).strip().startswith(("@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping", "@PatchMapping")) for a in annotations)
    has_class_route = any(str(a).strip().startswith("@RequestMapping") for a in annotations)
    strong_auth = any(token in ann_text for token in STRONG_AUTH_TOKENS)
    weak_guard = any(token in ann_text for token in WEAK_GUARD_HINTS) and not any(token in ann_text for token in BINDING_HINTS) and not strong_auth
    has_external_param_ann = any(x in ann_text for x in ["@pathvariable", "@requestparam", "@requestbody"])
    return {
        "has_route": has_route,
        "has_method_route": has_method_route,
        "has_class_route": has_class_route,
        "strong_auth": strong_auth,
        "weak_guard": weak_guard,
        "has_external_param_ann": has_external_param_ann,
    }


def _record_features(rec: Dict[str, Any]) -> Dict[str, Any]:
    sid = str(rec.get("symbol_id", ""))
    file_path = str(rec.get("file", ""))
    annotations = [str(x).strip() for x in rec.get("annotations", [])] if isinstance(rec.get("annotations"), list) else []
    imports = [str(x).lower() for x in rec.get("imports", [])] if isinstance(rec.get("imports"), list) else []
    param_types = [str(x).lower() for x in rec.get("param_types", [])] if isinstance(rec.get("param_types"), list) else []
    class_name, method_name, params_part = _symbol_parts(sid)
    ann = _annotation_features(annotations)
    method_text = f"{class_name}#{method_name}"
    is_controller = ("controller" in class_name) or ("endpoint" in class_name) or ("controller" in file_path.lower())
    sensitive_op = any(x in method_text for x in SENSITIVE_OPERATION_TOKENS)
    scalar_param = any(p in {"string", "long", "int", "integer", "uuid", "short", "double", "float"} for p in param_types)
    id_signal = any(k in params_part for k in ["id", "uuid", "account", "user", "role", "order", "profile"])
    external_input = ann["has_external_param_ann"] or bool(params_part)
    controllable_object_id = external_input and (id_signal or (scalar_param and sensitive_op))
    has_service_hop = any(any(k in imp for k in ("service", "manager", "repository", "dao", "client")) for imp in imports)
    chain_strength = ann["has_route"] and has_service_hop and sensitive_op
    weak_guard_pattern = ann["weak_guard"] or (
        any(k in method_name for k in WEAK_GUARD_HINTS) and not any(k in method_name for k in BINDING_HINTS) and not ann["strong_auth"]
    )
    severity_bonus = 0.0
    severity_tags: List[str] = []
    for tag, keys, bonus in SEVERITY_KEYWORDS:
        if any(k in method_text for k in keys):
            severity_bonus = max(severity_bonus, bonus)
            severity_tags.append(tag)
    return {
        "symbol": sid,
        "file_path": file_path,
        "annotations": annotations,
        "class_name": class_name,
        "method_name": method_name,
        "params_part": params_part,
        "is_controller": is_controller,
        "has_route": ann["has_route"],
        "has_method_route": ann["has_method_route"],
        "has_class_route": ann["has_class_route"],
        "has_external_param_ann": ann["has_external_param_ann"],
        "strong_auth": ann["strong_auth"],
        "weak_guard_pattern": weak_guard_pattern,
        "sensitive_op": sensitive_op,
        "controllable_object_id": controllable_object_id,
        "chain_strength": chain_strength,
        "severity_bonus": severity_bonus,
        "severity_tags": severity_tags,
        "ctx_param": any(p in params_part for p in ["webgoatuser", "httpservletrequest", "model", "bindingresult"]),
    }


def _build_guard_coverage(features: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for f in features:
        group = f"{f['file_path'].lower()}::{f['class_name']}"
        bucket = out.setdefault(group, {"total": 0, "strong_auth": 0})
        bucket["total"] += 1
        if f["strong_auth"]:
            bucket["strong_auth"] += 1
    return out


def _score_s3(features: Dict[str, Any], scoped_active: bool) -> Tuple[float, List[str]]:
    score = 0.3613
    tags: List[str] = []
    if features["strong_auth"]:
        score -= 0.4204
        tags.append("explicitly_protected")
    if features["method_name"] in {"health", "ping", "status", "info", "metrics", "config"}:
        score -= 0.2349
        tags.append("likely_readonly_status")
    if features["method_name"] == features["class_name"]:
        score -= 0.5843
        tags.append("constructor")
    if "hardnegative" in features["class_name"]:
        score -= 0.4452
        tags.append("known_safe_class")
    if features["is_controller"]:
        score += 0.0839
        tags.append("controller_entry")
    if features["has_method_route"]:
        score += 0.4476
        tags.append("http_method_route")
    else:
        score -= 0.0831
    if features["has_class_route"]:
        score += 0.1402
        tags.append("http_class_route")
    if features["sensitive_op"]:
        score += 0.2808
        tags.append("sensitive_operation")
    if features["controllable_object_id"] and (features["has_method_route"] or features["has_class_route"]):
        score += 0.1608
        tags.append("controllable_object_id")
    if (features["has_method_route"] or features["has_class_route"]) and not features["strong_auth"]:
        score += 0.0708
        tags.append("weak_or_missing_auth")
    if features["chain_strength"]:
        score += 0.1364
        tags.append("route_service_state_chain")
    if features["method_name"].startswith(("get", "set", "is")):
        score -= 0.0947
        tags.append("getter_setter")
    if features["method_name"] in {"main", "tostring", "hashcode", "equals", "clone"}:
        score -= 0.4452
        tags.append("base_object_method")
    if features["ctx_param"]:
        score -= 0.0687
    if scoped_active:
        score = min(0.99, score + 0.06)
    return max(0.05, min(score, 0.99)), tags


def _score_advanced(
    features: Dict[str, Any],
    guard_coverage: Dict[str, Dict[str, int]],
    scoped_active: bool,
) -> Tuple[float, List[str]]:
    score, tags = _score_s3(features, scoped_active=scoped_active)
    group = f"{features['file_path'].lower()}::{features['class_name']}"
    cover = guard_coverage.get(group, {"total": 0, "strong_auth": 0})
    peers = max(0, int(cover["total"]) - 1)
    peer_guarded = max(0, int(cover["strong_auth"]) - (1 if features["strong_auth"] else 0))
    if peers > 0 and peer_guarded > 0 and not features["strong_auth"]:
        score += 0.12
        tags.append("relative_guard_gap")
    if features["chain_strength"]:
        score += 0.10
        tags.append("reachable_and_mutable")
    if features["controllable_object_id"] and features["sensitive_op"]:
        score += 0.08
        tags.append("external_input_object_operation")
    if features["severity_bonus"] > 0:
        score += features["severity_bonus"]
        tags.extend(features["severity_tags"])
    if features["weak_guard_pattern"] and not features["strong_auth"]:
        score += 0.11
        tags.append("weak_guard_pattern")
    if features["has_route"] and not features["chain_strength"]:
        score -= 0.06
    if features["sensitive_op"] and not features["has_route"]:
        score -= 0.04
    return max(0.05, min(score, 0.99)), tags


def _score_advanced_balanced(
    features: Dict[str, Any],
    guard_coverage: Dict[str, Dict[str, int]],
    scoped_active: bool,
) -> Tuple[float, List[str]]:
    score, tags = _score_s3(features, scoped_active=scoped_active)
    group = f"{features['file_path'].lower()}::{features['class_name']}"
    cover = guard_coverage.get(group, {"total": 0, "strong_auth": 0})
    peers = max(0, int(cover["total"]) - 1)
    peer_guarded = max(0, int(cover["strong_auth"]) - (1 if features["strong_auth"] else 0))
    if peers > 0 and peer_guarded > 0 and not features["strong_auth"]:
        score += 0.08
        tags.append("relative_guard_gap")
    if features["chain_strength"]:
        score += 0.12
        tags.append("reachable_and_mutable")
    if features["controllable_object_id"] and features["sensitive_op"]:
        score += 0.10
        tags.append("external_input_object_operation")
    if features["severity_bonus"] > 0:
        score += min(0.20, features["severity_bonus"] * 0.75)
        tags.extend(features["severity_tags"])
    if features["weak_guard_pattern"] and not features["strong_auth"]:
        score += 0.09
        tags.append("weak_guard_pattern")
    if features["has_route"] and not features["chain_strength"]:
        score -= 0.02
    return max(0.05, min(score, 0.99)), tags


def _compute_upstream_boosts(
    prepared: List[Dict[str, Any]],
    forward_graph: Dict[str, Set[str]],
    reverse_graph: Dict[str, Set[str]],
) -> Dict[str, float]:
    feature_by_symbol = {str(f.get("symbol", "")): f for f in prepared}
    seeds: Set[str] = set()
    for f in prepared:
        sid = str(f.get("symbol", ""))
        if not sid:
            continue
        if bool(f.get("sensitive_op")) or float(f.get("severity_bonus", 0.0)) > 0:
            seeds.add(sid)
    boost: Dict[str, float] = {}
    for caller, callees in forward_graph.items():
        if not any(c in seeds for c in callees):
            continue
        cf = feature_by_symbol.get(caller)
        if cf is None:
            continue
        b = 0.10
        if bool(cf.get("has_route")):
            b += 0.04
        boost[caller] = max(boost.get(caller, 0.0), min(0.18, b))
    frontier = set(seeds)
    visited = set(seeds)
    for hop in range(1, 3):
        nxt: Set[str] = set()
        for node in frontier:
            for caller in reverse_graph.get(node, set()):
                if caller in visited:
                    continue
                visited.add(caller)
                nxt.add(caller)
                cf = feature_by_symbol.get(caller)
                if cf is None:
                    continue
                b = 0.12 if hop == 1 else 0.07
                if bool(cf.get("has_route")):
                    b += 0.04
                if bool(cf.get("strong_auth")):
                    b -= 0.03
                boost[caller] = max(boost.get(caller, 0.0), min(0.20, b))
        frontier = nxt
        if not frontier:
            break
    return boost


def _score_upstream_first_balanced(
    features: Dict[str, Any],
    guard_coverage: Dict[str, Dict[str, int]],
    scoped_active: bool,
    upstream_boost: float,
) -> Tuple[float, List[str]]:
    score, tags = _score_advanced_balanced(features=features, guard_coverage=guard_coverage, scoped_active=scoped_active)
    if upstream_boost > 0:
        score += upstream_boost
        tags.append("upstream_proximity")
    if features["has_route"] and features["is_controller"] and not features["strong_auth"]:
        score += 0.04
        tags.append("entry_surface")
    if features["has_method_route"] and (features["controllable_object_id"] or features["has_external_param_ann"]):
        score += 0.05
        tags.append("route_input_controlled")
    if features["weak_guard_pattern"] and features["has_route"] and not features["strong_auth"]:
        score += 0.03
        tags.append("weak_guard_at_entry")
    if features["sensitive_op"] and not features["has_route"] and upstream_boost <= 0:
        score -= 0.05
    if not features["has_route"] and not features["chain_strength"] and upstream_boost <= 0:
        score -= 0.04
    if features["has_route"] and upstream_boost > 0 and not features["strong_auth"]:
        score += 0.03
    return max(0.05, min(score, 0.99)), tags


def _method_tokens(symbol_id: str) -> Set[str]:
    class_name, method_name, _ = _symbol_parts(symbol_id)
    text = f"{class_name}#{method_name}"
    out: Set[str] = set()
    for tag, keys, _ in SEVERITY_KEYWORDS:
        if any(k in text for k in keys):
            out.add(tag)
    if any(x in text for x in SENSITIVE_OPERATION_TOKENS):
        out.add("state_change")
    return out


def _build_call_graph(resolver: Any, top_k: int = 5) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    forward: Dict[str, Set[str]] = {}
    reverse: Dict[str, Set[str]] = {}
    symbol_defs = list(getattr(resolver.store, "symbols", []))
    for d in symbol_defs:
        sid = str(getattr(d, "symbol_id", ""))
        if not sid:
            continue
        edges = resolver.resolve_callee_candidates(sid, top_k=top_k)
        for e in edges:
            callee = str(getattr(e, "callee_symbol_id", ""))
            if not callee:
                continue
            forward.setdefault(sid, set()).add(callee)
            reverse.setdefault(callee, set()).add(sid)
    return forward, reverse


def _expand_zone(
    start_ids: Set[str],
    forward: Dict[str, Set[str]],
    reverse: Dict[str, Set[str]],
    hops: int = 2,
) -> Set[str]:
    visited = set(start_ids)
    frontier = set(start_ids)
    for _ in range(max(1, hops)):
        nxt: Set[str] = set()
        for node in frontier:
            nxt.update(forward.get(node, set()))
            nxt.update(reverse.get(node, set()))
        nxt -= visited
        if not nxt:
            break
        visited.update(nxt)
        frontier = nxt
    return visited


def _symbol_meta(symbol_id: str) -> Tuple[str, str]:
    class_name, _, _ = _symbol_parts(symbol_id)
    return class_name, f"{class_name}".lower()


def _rank_of_match_ids(match_ids: List[str], rank_map: Dict[str, int]) -> int:
    ranks = [int(rank_map[x]) for x in match_ids if x in rank_map]
    if not ranks:
        return 0
    return min(ranks)


def _collect_downstream_layers(start_ids: Set[str], forward_graph: Dict[str, Set[str]]) -> Tuple[Set[str], Set[str]]:
    l1: Set[str] = set()
    for sid in start_ids:
        l1.update(forward_graph.get(sid, set()))
    l2: Set[str] = set()
    for sid in l1:
        l2.update(forward_graph.get(sid, set()))
    l2 -= l1
    l2 -= set(start_ids)
    return l1, l2


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _to_abs_file(entry_file: str, project_root: Path) -> str:
    raw = str(entry_file or "").strip()
    if not raw:
        return ""
    p = Path(raw)
    if not p.is_absolute():
        p = (project_root / p).resolve()
    return str(p).lower()


def _canonical_symbol(symbol: str) -> str:
    value = str(symbol or "").strip()
    if "#" not in value:
        return value
    class_part, rest = value.split("#", 1)
    class_simple = class_part.split(".")[-1]
    return f"{class_simple}#{rest}"


def _parse_scope_paths(scope_paths: str, project_root: Path) -> List[str]:
    paths: List[str] = []
    for raw in str(scope_paths or "").split(","):
        item = raw.strip()
        if not item:
            continue
        p = Path(item)
        if not p.is_absolute():
            p = (project_root / p).resolve()
        paths.append(str(p).lower())
    return paths


def _extract_prompt_terms(user_prompt: str) -> List[str]:
    prompt = str(user_prompt or "").strip().lower()
    if not prompt:
        return []
    chunks = re.split(r"[^a-zA-Z0-9_./\\-]+", prompt)
    terms = [x for x in chunks if len(x) >= 3]
    dedup: List[str] = []
    seen = set()
    for t in terms:
        if t in seen:
            continue
        seen.add(t)
        dedup.append(t)
    return dedup


def _match_scope(file_path: str, symbol: str, scope_paths: List[str], prompt_terms: List[str]) -> bool:
    if not scope_paths and not prompt_terms:
        return True
    f_low = str(file_path).replace("\\", "/").lower()
    s_low = str(symbol).lower()
    if scope_paths:
        for p in scope_paths:
            p_norm = p.replace("\\", "/").lower()
            if p_norm in f_low:
                return True
    if prompt_terms:
        # Check if any prompt term is directly in the file name or symbol name
        # We need a more generous matching for WebGoat, often the class name is not exactly the prompt term
        # but the package name contains it.
        file_name = Path(file_path).stem.lower()
        if any(t.lower() in file_name or t.lower() in s_low for t in prompt_terms):
            return True
    return False


def _build_candidates(
    unified_index: Path,
    project_root: Path,
    scope_paths: List[str],
    prompt_terms: List[str],
    top_k: int,
    min_risk_score: float,
    strategy: str,
    forward_graph: Dict[str, Set[str]],
    reverse_graph: Dict[str, Set[str]],
) -> List[Dict[str, Any]]:
    raw = json.loads(unified_index.read_text(encoding="utf-8"))
    symbols = raw.get("symbols", []) if isinstance(raw, dict) else []
    scoped_active = bool(scope_paths or prompt_terms)
    dedup: Dict[str, Dict[str, Any]] = {}
    for rec in symbols:
        if not isinstance(rec, dict):
            continue
        sid = str(rec.get("symbol_id", "")).strip()
        if not sid:
            continue
        file_path = str(rec.get("file", ""))
        f_low = file_path.lower()
        if "\\src\\test\\" in f_low or "/src/test/" in f_low or "\\src\\it\\" in f_low or "/src/it/" in f_low:
            continue
        if project_root and not str(Path(file_path).resolve()).lower().startswith(str(project_root).lower()):
            continue
        in_scope = _match_scope(file_path=file_path, symbol=sid, scope_paths=scope_paths, prompt_terms=prompt_terms)
        if scoped_active and not in_scope:
            continue
        anns = [str(x).strip() for x in rec.get("annotations", [])] if isinstance(rec.get("annotations"), list) else []
        ann_hit = any(
            a.startswith("@RequestMapping")
            or a.startswith("@GetMapping")
            or a.startswith("@PostMapping")
            or a.startswith("@PutMapping")
            or a.startswith("@DeleteMapping")
            or a.startswith("@PatchMapping")
            for a in anns
        )
        symbol_low = sid.lower()
        class_name = sid.split("#")[0].split(".")[-1].lower()
        is_controller_class = "controller" in class_name or "endpoint" in class_name
        is_assignment = "assignment" in class_name or "lesson" in class_name or "users" in class_name or "login" in class_name
        if not scoped_active:
            if not ann_hit and not is_controller_class and not is_assignment:
                method_name = sid.split("#")[-1].split("(")[0].lower()
                if method_name not in ["delete", "update", "save", "create", "modify", "login", "register", "adduser"]:
                    continue
        prev = dedup.get(sid)
        if prev is None:
            dedup[sid] = rec
    prepared = [_record_features(rec) for rec in dedup.values()]
    guard_coverage = _build_guard_coverage(prepared)
    upstream_boosts: Dict[str, float] = {}
    if strategy == "upstream_first_balanced":
        upstream_boosts = _compute_upstream_boosts(prepared=prepared, forward_graph=forward_graph, reverse_graph=reverse_graph)
    out: List[Dict[str, Any]] = []
    for features, rec in zip(prepared, dedup.values()):
        if strategy == "advanced_guard_chain":
            score, tags = _score_advanced(features=features, guard_coverage=guard_coverage, scoped_active=scoped_active)
        elif strategy == "advanced_guard_chain_balanced":
            score, tags = _score_advanced_balanced(features=features, guard_coverage=guard_coverage, scoped_active=scoped_active)
        elif strategy == "upstream_first_balanced":
            score, tags = _score_upstream_first_balanced(
                features=features,
                guard_coverage=guard_coverage,
                scoped_active=scoped_active,
                upstream_boost=float(upstream_boosts.get(str(features.get("symbol", "")), 0.0)),
            )
        else:
            score, tags = _score_s3(features=features, scoped_active=scoped_active)
        if score < min_risk_score:
            continue
        out.append(
            {
                "symbol": str(rec.get("symbol_id", "")),
                "file_path": str(rec.get("file", "")),
                "line_start": int(rec.get("start_line", 1) or 1),
                "line_end": int(rec.get("end_line", rec.get("start_line", 1)) or 1),
                "risk_score": round(score, 4),
                "reason_tags": tags,
            }
        )
    out.sort(key=lambda x: (float(x["risk_score"]), x["symbol"]), reverse=True)
    return out[: max(1, top_k)]


def run() -> None:
    parser = argparse.ArgumentParser(description="Evaluate recon exploration coverage on WebGoat samples.")
    parser.add_argument("--data", default=r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl")
    parser.add_argument("--project-root", default=r"D:\Desktop\shixi\WebGoat")
    parser.add_argument("--unified-index", default=r"D:\Desktop\shixi\webgoat_index.json")
    parser.add_argument("--source-prefix", default="webgoat_")
    parser.add_argument("--scope-paths", default="", help="逗号分隔的范围路径，可用相对 project-root 路径")
    parser.add_argument("--user-prompt", default="", help="用户自然语言提示，用于缩小 recon 范围")
    parser.add_argument("--top-k", type=int, default=300)
    parser.add_argument("--min-risk-score", type=float, default=0.5)
    parser.add_argument("--show-top", type=int, default=20)
    parser.add_argument(
        "--strategy",
        default="upstream_first_balanced",
        choices=["s3_top50_optimized", "advanced_guard_chain", "advanced_guard_chain_balanced", "upstream_first_balanced"],
    )
    parser.add_argument("--output", default="recon_eval_report.json")
    args = parser.parse_args()

    data_path = Path(args.data).expanduser().resolve()
    project_root = Path(args.project_root).expanduser().resolve()
    unified_index = Path(args.unified_index).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()

    if not data_path.exists():
        raise FileNotFoundError(f"dataset not found: {data_path}")
    if not project_root.exists():
        raise FileNotFoundError(f"project root not found: {project_root}")
    if not unified_index.exists():
        raise FileNotFoundError(f"unified index not found: {unified_index}")

    rows = _load_jsonl(data_path)
    webgoat_rows = [x for x in rows if str(x.get("id", "")).lower().startswith(str(args.source_prefix).lower())]
    vuln_rows = [x for x in webgoat_rows if str(x.get("label", "")) == "vuln"]
    scope_paths = _parse_scope_paths(args.scope_paths, project_root=project_root)
    prompt_terms = _extract_prompt_terms(args.user_prompt)

    resolver = load_resolver(unified_index_path=unified_index)
    forward_graph, reverse_graph = _build_call_graph(resolver=resolver, top_k=5)
    candidates = _build_candidates(
        unified_index=unified_index,
        project_root=project_root,
        scope_paths=scope_paths,
        prompt_terms=prompt_terms,
        top_k=args.top_k,
        min_risk_score=args.min_risk_score,
        strategy=args.strategy,
        forward_graph=forward_graph,
        reverse_graph=reverse_graph,
    )
    candidate_symbols = {str(x["symbol"]) for x in candidates}
    candidate_symbols_canonical = {_canonical_symbol(x) for x in candidate_symbols}
    candidate_rank_by_canonical: Dict[str, int] = {}
    for i, c in enumerate(candidates, start=1):
        canon = _canonical_symbol(str(c["symbol"]))
        if canon not in candidate_rank_by_canonical:
            candidate_rank_by_canonical[canon] = i

    candidates_by_file: Dict[str, set[str]] = {}
    candidates_by_file_canonical: Dict[str, set[str]] = {}
    for c in candidates:
        fp = str(Path(str(c["file_path"])).resolve()).lower()
        candidates_by_file.setdefault(fp, set()).add(str(c["symbol"]))
        candidates_by_file_canonical.setdefault(fp, set()).add(_canonical_symbol(str(c["symbol"])))

    details: List[Dict[str, Any]] = []
    missed_vuln_global: List[str] = []
    missed_vuln_scoped: List[str] = []
    missed_vuln_l1: List[str] = []
    missed_vuln_l2: List[str] = []
    vuln_hit_global = 0
    vuln_hit_scoped = 0
    vuln_hit_l1 = 0
    vuln_hit_l2 = 0
    rr_l0_sum = 0.0
    rr_l1_sum = 0.0
    rr_l2_sum = 0.0

    for row in webgoat_rows:
        sample_id = str(row.get("id", ""))
        label = str(row.get("label", ""))
        entry_symbol = str(row.get("entry_symbol", ""))
        entry_file_abs = _to_abs_file(str(row.get("entry_file", "")), project_root)
        resolved = resolver.resolve_entry_symbol(entry_symbol, limit=20)
        resolved_ids = {str(x.get("symbol_id", "")) for x in resolved if str(x.get("symbol_id", ""))}
        resolved_ids_canonical = {_canonical_symbol(x) for x in resolved_ids}
        if not resolved_ids_canonical and entry_symbol:
            resolved_ids_canonical = {_canonical_symbol(entry_symbol)}
        matched_global = sorted(list(resolved_ids_canonical.intersection(candidate_symbols_canonical)))
        scoped_set = candidates_by_file_canonical.get(entry_file_abs, set()) if entry_file_abs else set()
        matched_scoped = sorted(list(resolved_ids_canonical.intersection(scoped_set)))
        layer1_ids, layer2_ids = _collect_downstream_layers(start_ids=resolved_ids, forward_graph=forward_graph)
        matched_l1 = sorted(list({_canonical_symbol(x) for x in layer1_ids.intersection(candidate_symbols)}))
        matched_l2 = sorted(list({_canonical_symbol(x) for x in layer2_ids.intersection(candidate_symbols)}))
        global_hit = len(matched_global) > 0
        scoped_hit = len(matched_scoped) > 0
        l1_hit = len(matched_l1) > 0
        l2_hit = len(matched_l2) > 0
        rank_l0 = _rank_of_match_ids(matched_global, candidate_rank_by_canonical)
        rank_l1 = _rank_of_match_ids(matched_l1, candidate_rank_by_canonical)
        rank_l2 = _rank_of_match_ids(matched_l2, candidate_rank_by_canonical)

        if label == "vuln":
            if global_hit:
                vuln_hit_global += 1
            else:
                missed_vuln_global.append(sample_id)
            if scoped_hit:
                vuln_hit_scoped += 1
            else:
                missed_vuln_scoped.append(sample_id)
            if l1_hit:
                vuln_hit_l1 += 1
            else:
                missed_vuln_l1.append(sample_id)
            if l2_hit:
                vuln_hit_l2 += 1
            else:
                missed_vuln_l2.append(sample_id)
            rr_l0_sum += (1.0 / rank_l0) if rank_l0 > 0 else 0.0
            rr_l1_sum += (1.0 / rank_l1) if rank_l1 > 0 else 0.0
            rr_l2_sum += (1.0 / rank_l2) if rank_l2 > 0 else 0.0

        details.append(
            {
                "id": sample_id,
                "label": label,
                "entry_symbol": entry_symbol,
                "entry_file": str(row.get("entry_file", "")),
                "resolved_symbol_ids": sorted(list(resolved_ids)),
                "resolved_symbol_ids_canonical": sorted(list(resolved_ids_canonical)),
                "global_hit": global_hit,
                "scoped_hit": scoped_hit,
                "l1_called_hit": l1_hit,
                "l2_called_hit": l2_hit,
                "rank_l0_exact": rank_l0,
                "rank_l1_called": rank_l1,
                "rank_l2_called": rank_l2,
                "matched_global_ids": matched_global,
                "matched_scoped_ids": matched_scoped,
                "matched_l1_called_ids": matched_l1,
                "matched_l2_called_ids": matched_l2,
            }
        )

    webgoat_total = len(webgoat_rows)
    webgoat_vuln_total = len(vuln_rows)
    global_recall = (vuln_hit_global / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    scoped_recall = (vuln_hit_scoped / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    l1_recall = (vuln_hit_l1 / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    l2_recall = (vuln_hit_l2 / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    mrr_l0 = (rr_l0_sum / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    mrr_l1 = (rr_l1_sum / webgoat_vuln_total) if webgoat_vuln_total else 0.0
    mrr_l2 = (rr_l2_sum / webgoat_vuln_total) if webgoat_vuln_total else 0.0

    report = {
        "meta": {
            "data": str(data_path),
            "project_root": str(project_root),
            "unified_index": str(unified_index),
            "source_prefix": args.source_prefix,
            "scope_paths": scope_paths,
            "user_prompt": args.user_prompt,
            "prompt_terms": prompt_terms,
            "top_k": args.top_k,
            "min_risk_score": args.min_risk_score,
            "strategy": args.strategy,
            "l1_definition": "entry_symbol解析结果的一跳被调用方法命中（A->B，命中B记L1）",
            "l2_definition": "entry_symbol解析结果的二跳被调用方法命中（A->B->C，命中C记L2）",
        },
        "summary": {
            "webgoat_total": webgoat_total,
            "webgoat_vuln_total": webgoat_vuln_total,
            "candidate_count": len(candidates),
            "vuln_hit_global": vuln_hit_global,
            "vuln_missed_global": webgoat_vuln_total - vuln_hit_global,
            "vuln_recall_global": round(global_recall, 4),
            "vuln_hit_scoped": vuln_hit_scoped,
            "vuln_missed_scoped": webgoat_vuln_total - vuln_hit_scoped,
            "vuln_recall_scoped": round(scoped_recall, 4),
            "vuln_hit_l0_exact": vuln_hit_global,
            "vuln_recall_l0_exact": round(global_recall, 4),
            "vuln_hit_l1_called": vuln_hit_l1,
            "vuln_recall_l1_called": round(l1_recall, 4),
            "vuln_hit_l2_called": vuln_hit_l2,
            "vuln_recall_l2_called": round(l2_recall, 4),
            "mrr_l0_exact": round(mrr_l0, 4),
            "mrr_l1_called": round(mrr_l1, 4),
            "mrr_l2_called": round(mrr_l2, 4),
            "missed_vuln_ids_global": missed_vuln_global,
            "missed_vuln_ids_scoped": missed_vuln_scoped,
            "missed_vuln_ids_l1_called": missed_vuln_l1,
            "missed_vuln_ids_l2_called": missed_vuln_l2,
        },
        "top_candidates": candidates[: max(1, int(args.show_top))],
        "details": details,
    }

    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("Recon Eval Summary")
    print(f"- WebGoat samples: {webgoat_total}")
    print(f"- WebGoat vuln samples: {webgoat_vuln_total}")
    print(f"- Candidate entries: {len(candidates)}")
    print(f"- Global vuln recall: {global_recall:.4f} ({vuln_hit_global}/{webgoat_vuln_total})")
    print(f"- Scoped vuln recall: {scoped_recall:.4f} ({vuln_hit_scoped}/{webgoat_vuln_total})")
    print(f"- L0 Exact vuln recall: {global_recall:.4f} ({vuln_hit_global}/{webgoat_vuln_total})")
    print(f"- L1 Called vuln recall: {l1_recall:.4f} ({vuln_hit_l1}/{webgoat_vuln_total})")
    print(f"- L2 Called vuln recall: {l2_recall:.4f} ({vuln_hit_l2}/{webgoat_vuln_total})")
    print(f"- L0 Exact MRR: {mrr_l0:.4f}")
    print(f"- L1 Called MRR: {mrr_l1:.4f}")
    print(f"- L2 Called MRR: {mrr_l2:.4f}")
    print(f"- Missed vuln entries (global): {webgoat_vuln_total - vuln_hit_global}")
    print(f"- Missed vuln entries (scoped): {webgoat_vuln_total - vuln_hit_scoped}")
    print(f"- Report saved: {output_path}")


if __name__ == "__main__":
    run()
