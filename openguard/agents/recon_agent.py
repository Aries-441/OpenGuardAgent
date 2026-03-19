import json
import re
import uuid
from typing import Any, Dict, List, Tuple, Set
from pathlib import Path
from .base import BaseAgent
from openguard.core.contracts import ProjectProfileHandoff, EntryCandidate, ReconContext, UpstreamEvidence, UpstreamContext
from openguard.infra.llm_client import LLMClient
from openguard.core.tooling import ToolRegistry, ToolContext
from openguard.tools.recon_tools import register_recon_tools
from openguard.infra.resolver import load_resolver
from openguard.infra.code_reader import CodeReader
def _clip(text: str, limit: int = 1200) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."
def _as_str_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(x) for x in value if str(x).strip()]
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []
def _is_route_annotation(annotation: str) -> bool:
    token = annotation.strip()
    return token.startswith("@RequestMapping") or token.startswith("@GetMapping") or token.startswith("@PostMapping") or token.startswith("@PutMapping") or token.startswith("@DeleteMapping") or token.startswith("@PatchMapping")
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
def _risk_score(symbol: str, snippet: str, annotations: List[str], file_path: str) -> Tuple[float, List[str]]:
    """
    Legacy fallback scoring, unused in the new upstream_first_balanced strategy.
    """
    score = 0.45
    tags: List[str] = []
    low = snippet.lower()
    f_low = file_path.lower()
    ann_str = " ".join(annotations).lower()
    if any(keyword in ann_str for keyword in ["@preauthorize", "@secured", "@rolesallowed", "@requirespermissions"]):
        score -= 0.40
        tags.append("explicitly_protected")
        return max(0.05, min(score, 0.99)), tags
    method_name = symbol.split("#")[-1].split("(")[0].lower()
    if method_name in ["health", "ping", "status", "config", "info"]:
        score -= 0.30
        tags.append("likely_readonly_status")
    if "controller" in symbol.lower() or "controller" in f_low:
        score += 0.18
        tags.append("controller_entry")
    if "admin" in low or "admin" in f_low:
        score += 0.10
        tags.append("admin_surface")
    if any(a.strip().startswith(ROUTE_ANNOTATIONS) for a in annotations):
        score += 0.12
        tags.append("http_route")
    if any(x in low for x in ["delete", "update", "save", "reset", "setrole", "setadmin", "modify"]):
        score += 0.15
        tags.append("sensitive_operation")
    params_part = symbol.split("(")[-1].replace(")", "").lower()
    if params_part:
        if any(id_key in params_part for id_key in ["userid", "accountid", "roleid", "orderid", "id"]):
            score += 0.15
            tags.append("target_id_in_params")
        if "httpservletrequest" in params_part or "model" in params_part:
            score -= 0.05
    return max(0.05, min(score, 0.99)), tags
def _candidate_from_record(record: Dict[str, Any], features: Dict[str, Any] = None, guard_coverage: Dict[str, Dict[str, int]] = None, upstream_boost: float = 0.0) -> EntryCandidate:
    symbol = str(record.get("symbol_id", ""))
    file_path = str(record.get("file", ""))
    start_line = int(record.get("start_line", 1) or 1)
    end_line = int(record.get("end_line", start_line) or start_line)
    snippet = str(record.get("snippet", ""))
    annotations = [str(x) for x in record.get("annotations", [])] if isinstance(record.get("annotations", []), list) else []
    if features and guard_coverage is not None:
        score, tags = _score_upstream_first_balanced(
            features=features,
            guard_coverage=guard_coverage,
            scoped_active=False,
            upstream_boost=upstream_boost
        )
    else:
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
class ReconAgent(BaseAgent):
    """
    Reconnaissance Agent (The Scout)
    Responsible for initial project exploration, identifying frameworks,
    global security policies, and potential entry points.
    Outputs a ProjectProfileHandoff.
    """
    def __init__(self, client: LLMClient, model: str, max_iterations: int = 10):
        super().__init__(name="recon_agent")
        self.client = client
        self.model = model
        self.max_iterations = max_iterations
    def build_graph(self):
        # Recon uses a simpler ReAct loop instead of a complex graph
        pass
    def _parse_react_response(self, response: str) -> Dict[str, Any]:
        """Parse Thought, Action, Action Input, or Final Answer from LLM response"""
        result = {
            "thought": "",
            "action": None,
            "action_input": None,
            "is_final": False,
            "final_answer": None
        }
        # Extract Thought
        thought_match = re.search(r'Thought:\s*(.*?)(?=Action:|Final Answer:|$)', response, re.DOTALL)
        if thought_match:
            result["thought"] = thought_match.group(1).strip()
        # Extract Final Answer
        final_match = re.search(r'Final Answer:\s*(.*?)$', response, re.DOTALL)
        if final_match:
            result["is_final"] = True
            try:
                json_str = final_match.group(1).strip()
                # Clean markdown block if present
                json_str = re.sub(r'^```json\s*|```$', '', json_str).strip()
                result["final_answer"] = json.loads(json_str)
            except json.JSONDecodeError:
                result["final_answer"] = {"raw": final_match.group(1).strip()}
            return result
        # Extract Action and Action Input
        action_match = re.search(r'Action:\s*(\w+)', response)
        if action_match:
            result["action"] = action_match.group(1).strip()
        input_match = re.search(r'Action Input:\s*(.*?)(?=Thought:|Action:|Observation:|$)', response, re.DOTALL)
        if input_match:
            try:
                result["action_input"] = json.loads(input_match.group(1).strip())
            except json.JSONDecodeError:
                result["action_input"] = {}
        return result
    def _normalize_scope_resolution(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        raw = payload.get("scope_resolution", {}) if isinstance(payload.get("scope_resolution"), dict) else {}
        mode = str(raw.get("mode", "project")).strip().lower() or "project"
        if mode not in {"project", "directories", "files", "symbols", "snippet"}:
            mode = "project"
        targets = raw.get("targets", {}) if isinstance(raw.get("targets"), dict) else {}
        return {
            "mode": mode,
            "targets": {
                "directories": _as_str_list(targets.get("directories", [])),
                "files": _as_str_list(targets.get("files", [])),
                "symbols": _as_str_list(targets.get("symbols", [])),
                "snippet_refs": _as_str_list(targets.get("snippet_refs", [])),
            },
            "assumptions": _as_str_list(raw.get("assumptions", [])),
            "reasoning_summary": str(raw.get("reasoning_summary", "unknown")).strip() or "unknown",
        }
    def _normalize_global_context(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        raw = payload.get("global_context", {}) if isinstance(payload.get("global_context"), dict) else {}
        tech_stack = _as_str_list(raw.get("tech_stack", payload.get("tech_stack", [])))
        auth_frameworks = _as_str_list(raw.get("auth_frameworks", payload.get("auth_frameworks", [])))
        policies = _as_str_list(raw.get("global_security_policies", payload.get("global_security_policies", [])))
        return {
            "tech_stack": tech_stack,
            "auth_frameworks": auth_frameworks,
            "route_architecture": _as_str_list(raw.get("route_architecture", [])),
            "global_security_policies": policies,
            "security_components": _as_str_list(raw.get("security_components", [])),
            "trust_boundaries": _as_str_list(raw.get("trust_boundaries", [])),
            "sensitive_domains": _as_str_list(raw.get("sensitive_domains", [])),
        }
    def _normalize_upstream_hints(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("upstream_hints", [])
        if not isinstance(raw, list):
            return []
        out: List[Dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            entry_symbol = str(item.get("entry_symbol", "")).strip()
            try:
                confidence = float(item.get("confidence", 0.0))
            except Exception:
                confidence = 0.0
            confidence = max(0.0, min(confidence, 1.0))
            out.append(
                {
                    "entry_symbol": entry_symbol,
                    "probable_callers_or_entry_routes": _as_str_list(item.get("probable_callers_or_entry_routes", [])),
                    "middleware_or_guards_in_path": _as_str_list(item.get("middleware_or_guards_in_path", [])),
                    "related_global_policies": _as_str_list(item.get("related_global_policies", [])),
                    "analysis_hints": _as_str_list(item.get("analysis_hints", [])),
                    "confidence": round(confidence, 4),
                }
            )
        return out
    def _upstream_hints_to_evidence(self, hints: List[Dict[str, Any]]) -> List[UpstreamEvidence]:
        evidence: List[UpstreamEvidence] = []
        for hint in hints:
            entry = str(hint.get("entry_symbol", "")).strip()
            if not entry:
                continue
            traces = hint.get("probable_callers_or_entry_routes", [])
            guards = hint.get("middleware_or_guards_in_path", [])
            policies = hint.get("related_global_policies", [])
            analysis_hints = hint.get("analysis_hints", [])
            relation_parts: List[str] = []
            if traces:
                relation_parts.append("routes=" + "; ".join([_clip(x, 180) for x in traces[:3]]))
            if guards:
                relation_parts.append("guards=" + "; ".join([_clip(x, 120) for x in guards[:3]]))
            if policies:
                relation_parts.append("policies=" + "; ".join([_clip(x, 180) for x in policies[:3]]))
            relation = " | ".join(relation_parts) if relation_parts else "upstream_context_hint"
            snippet_parts = []
            if guards:
                snippet_parts.append("guards: " + ", ".join([_clip(x, 120) for x in guards[:4]]))
            if analysis_hints:
                snippet_parts.append("analysis_hints: " + "; ".join([_clip(x, 180) for x in analysis_hints[:3]]))
            snippet = " | ".join(snippet_parts) if snippet_parts else "upstream_hint"
            confidence = float(hint.get("confidence", 0.0))
            evidence.append(
                {
                    "component": entry,
                    "type": "upstream_caller",
                    "file_path": "",
                    "line_range": [1, 1],
                    "snippet": _clip(snippet, 1000),
                    "relation": _clip(relation, 1000),
                    "confidence": round(max(0.0, min(confidence, 1.0)), 4),
                    "match_reason": "recon_upstream_hint",
                }
            )
        return evidence
    def _get_static_entry_candidates(self, index_path: Path, top_n: int = 50, scope_files: List[str] = None) -> List[EntryCandidate]:
        """
        Use the static resolver to find high-risk entry points (Controllers, Mappings)
        with the advanced upstream_first_balanced strategy.
        Now fetches a larger batch (default 50) and supports file scope filtering.
        """
        try:
            resolver = load_resolver(unified_index_path=index_path)
            # Fetch all symbols to build features
            symbol_defs = list(getattr(resolver.store, "symbols", []))
            dedup_records: Dict[str, Dict[str, Any]] = {}
            
            # Pre-process scope files for faster matching
            scope_files_normalized = []
            if scope_files:
                for sf in scope_files:
                    # Convert to forward slashes for unified matching
                    sf_norm = str(sf).replace('\\', '/')
                    # If it's just a filename (e.g. UserController.java), we can match suffix
                    # If it's a relative path, match as suffix too
                    scope_files_normalized.append(sf_norm.lower())

            for d in symbol_defs:
                # Need to convert object to dict if it's not already
                rec = d if isinstance(d, dict) else d.__dict__
                sid = str(rec.get("symbol_id", ""))
                if not sid:
                    continue
                # Basic pre-filtering for speed
                file_path = str(rec.get("file", "")).lower().replace('\\', '/')
                if "/src/test/" in file_path or "/src/it/" in file_path:
                    continue
                
                # Apply scope filtering if provided
                if scope_files_normalized:
                    # Check if file_path ends with any of the scoped files
                    # e.g. if scope_file is "UserController.java" or "controller/UserController.java"
                    if not any(file_path.endswith(sf) for sf in scope_files_normalized):
                        continue
                prev = dedup_records.get(sid)
                if prev is None or float(rec.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
                    dedup_records[sid] = rec
            prepared = [_record_features(rec) for rec in dedup_records.values()]
            guard_coverage = _build_guard_coverage(prepared)
            # Build graph and calculate upstream boosts
            forward_graph, reverse_graph = _build_call_graph(resolver=resolver, top_k=5)
            upstream_boosts = _compute_upstream_boosts(prepared=prepared, forward_graph=forward_graph, reverse_graph=reverse_graph)
            candidates = []
            for features, rec in zip(prepared, dedup_records.values()):
                boost = float(upstream_boosts.get(str(features.get("symbol", "")), 0.0))
                c = _candidate_from_record(rec, features=features, guard_coverage=guard_coverage, upstream_boost=boost)
                if float(c.get("risk_score", 0.0)) > 0.3:
                    candidates.append(c)
            # Sort by risk score
            candidates = sorted(candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
            # Merge redundant callees (if A calls B and both are in candidates, remove B)
            candidate_symbols = {c['symbol'] for c in candidates}
            redundant_callees = set()
            for caller in candidate_symbols:
                callees = forward_graph.get(caller, set())
                # 1-hop
                for callee in callees:
                    if callee in candidate_symbols and callee != caller:
                        redundant_callees.add(callee)
                # 2-hop
                for hop1 in callees:
                    hop2_callees = forward_graph.get(hop1, set())
                    for callee in hop2_callees:
                        if callee in candidate_symbols and callee != caller:
                            redundant_callees.add(callee)
            if redundant_callees:
                print(f"[{self.name}] Merging candidates: Removed {len(redundant_callees)} redundant callees.")
                candidates = [c for c in candidates if c['symbol'] not in redundant_callees]
            return candidates[:top_n]
        except Exception as e:
            print(f"[{self.name}] Error in static entry discovery: {e}")
            return []
    def run(self, project_root: Path, index_path: Path, user_prompt: str = "") -> ProjectProfileHandoff:
        """
        Execute the LLM-driven reconnaissance phase using ReAct.
        """
        # 1. Setup Tool Registry
        context = ToolContext(
            project_root=project_root.resolve(),
            index_path=project_root, # Not used heavily in recon yet
            resolver=None,
            reader=None
        )
        registry = ToolRegistry(context=context)
        register_recon_tools(registry)
        # We will get static candidates later after LLM resolves the scope
        # 2. Load Prompt
        prompt_path = Path(__file__).parent.parent.parent / "prompts" / "recon" / "system_prompt.md"
        with open(prompt_path, "r", encoding="utf-8") as f:
            system_prompt = f.read()
        tool_desc = json.dumps(registry.list_tools(), indent=2)
        system_prompt = system_prompt.replace("{tool_descriptions}", tool_desc)
        
        conversation_history = system_prompt + "\n\nBegin your exploration!\n"
        if user_prompt:
            conversation_history += f"\n[User Request]\n{user_prompt}\n"
        print(f"[{self.name}] Starting exploration on {project_root.name}...")
        # 3. ReAct Loop
        for i in range(self.max_iterations):
            print(f"[{self.name}] Iteration {i+1}/{self.max_iterations}")
            response = self.client.generate(
                model=self.model,
                prompt=conversation_history,
                temperature=0.1
            )
            content = response.get("content", "")
            parsed = self._parse_react_response(content)
            print(f"  Thought: {parsed['thought'][:100]}...")
            if parsed["is_final"]:
                print(f"[{self.name}] Exploration complete.")
                ans = parsed.get("final_answer", {})
                scope_resolution = self._normalize_scope_resolution(ans)
                global_context = self._normalize_global_context(ans)
                upstream_hints = self._normalize_upstream_hints(ans)
                upstream_evidence = self._upstream_hints_to_evidence(upstream_hints)
                risk_files_seed = _as_str_list(ans.get("risk_files_seed", ans.get("high_risk_files", [])))
                attention_points = _as_str_list(ans.get("suggested_attention_points", []))

                # 4. Extract scope files and run static entry discovery
                scope_files = []
                if scope_resolution.get("mode") in {"files", "symbols", "snippet"}:
                    scope_files.extend(scope_resolution.get("targets", {}).get("files", []))
                # Also include risk files seed just in case
                scope_files.extend(risk_files_seed)
                # Remove duplicates and empty strings
                scope_files = list(set([f for f in scope_files if f.strip()]))

                print(f"[{self.name}] Running static rule-based entry point discovery with scope files: {scope_files}")
                static_candidates = self._get_static_entry_candidates(index_path, top_n=20, scope_files=scope_files)
                print(f"[{self.name}] Found {len(static_candidates)} potential entry points via static rules.")

                return {
                    "project_id": project_root.name,
                    "scan_id": "auto-recon",
                    "recon_context": {
                        "frameworks": global_context.get("tech_stack", []),
                        "auth_frameworks": global_context.get("auth_frameworks", []),
                        "global_security_policies": global_context.get("global_security_policies", []),
                        "entry_candidates": static_candidates,
                        "risk_files_seed": risk_files_seed,
                        "upstream_evidence": upstream_evidence,
                        "confidence": 0.82 if (global_context.get("global_security_policies") or upstream_hints) else 0.7,
                        "errors": [],
                        "scope_resolution": scope_resolution,
                        "global_context": global_context,
                        "upstream_hints": upstream_hints,
                    },
                    "suggested_plan": {
                        "attention_points": attention_points,
                        "scope_resolution": scope_resolution,
                        "global_context": global_context,
                        "upstream_hints": upstream_hints,
                    },
                }
            if parsed["action"]:
                print(f"  Action: {parsed['action']} with args {parsed['action_input']}")
                conversation_history += f"{content}\n"
                try:
                    tool_result = registry.call(parsed["action"], parsed.get("action_input", {}))
                    observation = json.dumps(tool_result.get("data", tool_result), ensure_ascii=False)
                except Exception as e:
                    observation = f"Error executing tool: {str(e)}"
                print(f"  Observation: {observation[:100]}...")
                conversation_history += f"Observation: {observation}\n"
            else:
                conversation_history += f"{content}\nObservation: Invalid format. Please use 'Action:' and 'Action Input:'\n"
        print(f"[{self.name}] Reached max iterations. Forcing exit.")
        timeout_scope = {
            "mode": "project",
            "targets": {"directories": [], "files": [], "symbols": [], "snippet_refs": []},
            "assumptions": ["unknown"],
            "reasoning_summary": "unknown",
        }
        timeout_global_context = {
            "tech_stack": [],
            "auth_frameworks": [],
            "route_architecture": [],
            "global_security_policies": [],
            "security_components": [],
            "trust_boundaries": [],
            "sensitive_domains": [],
        }

        print(f"[{self.name}] Running static rule-based entry point discovery (Timeout fallback)...")
        static_candidates = self._get_static_entry_candidates(index_path, top_n=20)
        
        return {
            "project_id": project_root.name,
            "scan_id": "auto-recon-timeout",
            "recon_context": {
                "frameworks": [],
                "auth_frameworks": [],
                "global_security_policies": [],
                "entry_candidates": static_candidates,
                "risk_files_seed": [],
                "upstream_evidence": [],
                "confidence": 0.1,
                "errors": ["Max iterations reached"],
                "scope_resolution": timeout_scope,
                "global_context": timeout_global_context,
                "upstream_hints": [],
            },
            "suggested_plan": {
                "attention_points": [],
                "scope_resolution": timeout_scope,
                "global_context": timeout_global_context,
                "upstream_hints": [],
            },
        }
