import re
import json
import hashlib
from pathlib import Path
from typing import Any, Dict, List, TypedDict

from openguard.core.analysis import _extract_json_object, _heuristic_verdict
from openguard.infra.code_reader import CodeReader
from openguard.core.knowledge import KnowledgeBase
from openguard.infra.llm_client import LLMClient
from openguard.core.prompt_templates import render_prompt
from openguard.infra.resolver import load_resolver
from openguard.core.state import ScanResult
from openguard.core.tooling import ToolError, ToolRegistry, build_default_tool_registry


class AgentState(TypedDict):
    entry_symbol: str
    code_snippets: List[Dict[str, Any]]
    entry_evidence_bootstrap_enabled: bool
    bootstrap_context: Dict[str, Any]
    extracted_context: Dict[str, Any]
    code_context_docs: List[str]
    auth_context_docs: List[str]
    knowledge_context_docs: List[str]
    prompt: str
    raw_output: str
    verdict: str
    risk_level: str
    auth_evidence: List[str]
    missing_checks: List[str]
    poc_payload: str
    rationale: str
    retry_count: int
    max_retries: int
    error_trace: str
    fallback_used: bool
    llm_calls: int
    client: LLMClient
    model: str
    temperature: float
    project_root: str
    knowledge_base_enabled: bool
    round: int
    max_rounds: int
    tool_calls: int
    tool_budget: int
    tool_timeout_ms: int
    pending_action: Dict[str, Any]
    tool_history: List[Dict[str, Any]]
    evidence_snippets: List[Dict[str, Any]]
    analysis_notes: List[Dict[str, Any]]
    decision_trace: List[Dict[str, Any]]
    tool_error_count: int
    error_codes: List[str]
    tools_schema: List[Dict[str, Any]]
    tool_registry: ToolRegistry
    final_result: ScanResult
    pending_verdict: Dict[str, Any]
    critic_history: List[Dict[str, Any]]
    critic_retry_count: int
    lite_review_flags: Dict[str, Any]
    access_context: Dict[str, Any]
    relation_facts: Dict[str, Any]
    gating_decision: Dict[str, Any]
    rule_decision: Dict[str, Any]
    local_context_aug: Dict[str, Any]
    bootstrap_grace_used: bool
    retrieval_coverage: Dict[str, Any]
    semantic_state: Dict[str, Any]
    guard_evidence_state: str
    semantic_revision: int
    semantic_refresh_reason: str
    missing_fact_types: List[str]
    missing_fact_strategy: Dict[str, Any]
    semantic_refresh_enabled: bool
    auth_first_retrieval_enabled: bool
    auth_lookup_enabled: bool
    unified_index_path: str
    evidence_graph: Dict[str, Any]
    decision_context: Dict[str, Any]
    recon_context: Dict[str, Any]
    recon_selected_entry: Dict[str, Any]
    upstream_context: Dict[str, Any]
    handoff_trace: List[Dict[str, Any]]


def _compact_lower(text: str) -> str:
    return re.sub(r"\s+", "", str(text or "").lower())


def _contains_any_token(compact_text: str, tokens: List[str]) -> bool:
    for token in tokens:
        if str(token or "").lower() in compact_text:
            return True
    return False


def _guard_fact_kind(expr: str) -> str:
    low = str(expr or "").lower()
    if any(token in low for token in ["hasrole", "permission", "preauthorize", "secured", "requirerole", "checkpermission", "forbidden", "deny"]):
        return "authz_guard"
    if "equals" in low and any(token in low for token in ["user", "owner", "account", "resource", "id", "principal"]):
        return "object_level_guard"
    if any(token in low for token in ["authenticate", "jwt", "token", "session", "securitycontext", "login"]):
        return "authn_guard"
    return "unknown_guard"


def _fact_item(
    *,
    fact_id: str,
    fact_type: str,
    source: str,
    confidence: str,
    file: str,
    line_range: List[int],
    snippet: str,
    name: str = "",
    kind: str = "",
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "fact_id": fact_id,
        "type": fact_type,
        "source": source,
        "confidence": confidence if confidence in {"low", "medium", "high"} else "medium",
        "file": file,
        "line_range": [int(line_range[0]), int(line_range[1])] if len(line_range) >= 2 else [0, 0],
        "snippet": snippet[:500],
    }
    if name:
        payload["name"] = name
    if kind:
        payload["kind"] = kind
    return payload


def _contains_any_stem(text: str, stems: List[str]) -> bool:
    terms = re.findall(r"[a-z][a-z0-9_]{1,63}", str(text or "").lower())
    return any(any(t.startswith(stem) for t in terms) for stem in stems)


def _doc_to_snippet_item(doc: str) -> Dict[str, Any]:
    raw = str(doc or "").strip()
    if not raw:
        return {}
    context_match = re.search(r"--- Context:\s*(.+?)\s*---\n([\s\S]+?)\n-+", raw)
    if context_match:
        return {
            "file": str(context_match.group(1)).strip(),
            "symbol": "",
            "snippet": str(context_match.group(2)).strip(),
            "start_line": 0,
            "end_line": 0,
            "role": "",
            "source": "context_block",
        }
    if "=== Symbol Definition ===" in raw and "snippet:" in raw:
        snippet_part = raw.split("snippet:", 1)[1]
        snippet_part = snippet_part.split("=========================", 1)[0].strip()
        symbol_line = ""
        file_line = ""
        for line in raw.splitlines():
            if line.startswith("symbol_id:"):
                symbol_line = line.replace("symbol_id:", "", 1).strip()
            if line.startswith("file:"):
                file_line = line.replace("file:", "", 1).strip()
        return {
            "file": file_line.split(":", 1)[0].strip() if file_line else "",
            "symbol": symbol_line,
            "snippet": snippet_part,
            "start_line": 0,
            "end_line": 0,
            "role": "",
            "source": "symbol_definition",
        }
    try:
        obj = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(obj, dict):
        return {}
    snippet = str(obj.get("snippet", "")).strip()
    if not snippet:
        return {}
    line_range = obj.get("line_range", [])
    start_line = 0
    end_line = 0
    if isinstance(line_range, list) and len(line_range) >= 2:
        try:
            start_line = int(line_range[0] or 0)
            end_line = int(line_range[1] or 0)
        except Exception:
            start_line = 0
            end_line = 0
    return {
        "file": str(obj.get("file", "")),
        "symbol": str(obj.get("symbol_id", "")),
        "snippet": snippet,
        "start_line": start_line,
        "end_line": end_line,
        "role": str(obj.get("chunk_type", "")),
        "source": str(obj.get("source_tool", "context_doc")),
    }


def _collect_context_snippets(state: AgentState) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    for item in state.get("code_snippets", []):
        if isinstance(item, dict) and str(item.get("snippet", "")).strip():
            merged.append(
                {
                    "file": str(item.get("file", "")),
                    "symbol": str(item.get("symbol", "")),
                    "snippet": str(item.get("snippet", "")),
                    "start_line": int(item.get("start_line", 0) or 0),
                    "end_line": int(item.get("end_line", 0) or 0),
                    "role": str(item.get("role", "")),
                    "source": "input_snippet",
                }
            )
    doc_candidates = [str(x) for x in state.get("code_context_docs", [])[:16]] + [str(x) for x in state.get("auth_context_docs", [])[:16]]
    for raw in doc_candidates:
        one = _doc_to_snippet_item(raw)
        if one:
            merged.append(one)
    dedup: List[Dict[str, Any]] = []
    seen = set()
    for item in merged:
        key = f"{str(item.get('file','')).lower()}|{str(item.get('symbol','')).lower()}|{hashlib.md5(str(item.get('snippet','')).encode('utf-8', errors='ignore')).hexdigest()}"
        if key in seen:
            continue
        seen.add(key)
        dedup.append(item)
    return dedup[:32]


def _extract_context(entry_symbol: str, snippets: List[Dict[str, Any]]) -> Dict[str, Any]:
    code_text = "\n\n".join(str(s.get("snippet", "")) for s in snippets)
    lower_text = code_text.lower()
    auth_markers = []
    for marker in [
        "authorize",
        "permission",
        "preauthorize",
        "securitycontextholder",
        "rbac",
        "currentusername",
        "forbidden",
        "jwt",
        "claims",
        "session",
    ]:
        if marker in lower_text:
            auth_markers.append(marker)
    var_candidates = re.findall(
        r"\b([A-Za-z_]\w*(?:user|userid|owner|resource|resourceid|authuser)\w*)\b",
        code_text,
        flags=re.IGNORECASE,
    )
    return {
        "entry_symbol": entry_symbol,
        "auth_markers": sorted(set(auth_markers))[:16],
        "variable_candidates": sorted(set(var_candidates))[:24],
    }


def _extract_access_context(state: AgentState) -> Dict[str, Any]:
    snippets = _collect_context_snippets(state)
    code_text = "\n\n".join(str(s.get("snippet", "")) for s in snippets)
    subjects: List[Dict[str, Any]] = []
    resources: List[Dict[str, Any]] = []
    owners: List[Dict[str, Any]] = []
    actions: List[str] = []
    auth_checks: List[str] = []
    subject_facts: List[Dict[str, Any]] = []
    resource_facts: List[Dict[str, Any]] = []
    guard_facts: List[Dict[str, Any]] = []
    sink_facts: List[Dict[str, Any]] = []
    path_facts: List[Dict[str, Any]] = []
    seq = 0
    for m in re.finditer(
        r"@CurrentUsername\s+(?:final\s+)?[A-Za-z_][\w<>\[\]]*\s+([A-Za-z_]\w*)",
        code_text,
    ):
        name = m.group(1)
        subjects.append({"name": name, "source": "CURRENT_USERNAME", "confidence": "high"})
        seq += 1
        subject_facts.append(
            _fact_item(
                fact_id=f"subject_{seq}",
                fact_type="subject_fact",
                source="annotation",
                confidence="high",
                file="",
                line_range=[0, 0],
                snippet=m.group(0),
                name=name,
                kind="principal",
            )
        )
    for m in re.finditer(
        r"@(?:PathVariable|RequestParam|RequestBody)\s*(?:\([^)]*\))?\s+(?:final\s+)?[A-Za-z_][\w<>\[\]]*\s+([A-Za-z_]\w*)",
        code_text,
    ):
        source = "REQUEST_BODY" if "@RequestBody" in m.group(0) else "REQUEST_PARAM"
        name = m.group(1)
        resources.append({"name": name, "source": source, "confidence": "high"})
        seq += 1
        resource_facts.append(
            _fact_item(
                fact_id=f"resource_{seq}",
                fact_type="resource_fact",
                source="parameter_annotation",
                confidence="high",
                file="",
                line_range=[0, 0],
                snippet=m.group(0),
                name=name,
                kind="request_bound",
            )
        )
    for m in re.finditer(
        r"([A-Za-z_]\w*)\s*=\s*\(\s*String\s*\)\s*.*getValue\(",
        code_text,
    ):
        name = m.group(1)
        subjects.append({"name": name, "source": "SESSION", "confidence": "medium"})
        seq += 1
        subject_facts.append(
            _fact_item(
                fact_id=f"subject_{seq}",
                fact_type="subject_fact",
                source="session_attr",
                confidence="medium",
                file="",
                line_range=[0, 0],
                snippet=m.group(0),
                name=name,
                kind="principal_candidate",
            )
        )
    for m in re.finditer(r"\b([A-Za-z_]\w*(?:owner|authUserId|currentUser|username)\w*)\b", code_text, flags=re.IGNORECASE):
        owners.append({"name": m.group(1), "source": "CODE_SYMBOL", "confidence": "medium"})
    if re.search(r"\b(save|update|delete|remove|reset|setRole|setAdmin|create|add|insert|grant|assign)\s*\(", code_text, flags=re.IGNORECASE):
        actions.extend(["write"])
    if re.search(r"\b(find|list|get|profile|view)\w*\s*\(", code_text, flags=re.IGNORECASE):
        actions.extend(["read"])
    for idx, snippet_item in enumerate(snippets):
        snippet = str(snippet_item.get("snippet", ""))
        role = str(snippet_item.get("role", ""))
        if role in {"sink", "sink_path", "guard_sink"} or re.search(
            r"\b(save|update|delete|remove|reset|setRole|setAdmin|create|add|insert|grant|assign)\s*\(",
            snippet,
            flags=re.IGNORECASE,
        ):
            seq += 1
            sink_facts.append(
                _fact_item(
                    fact_id=f"sink_{seq}",
                    fact_type="sink_fact",
                    source="snippet_role" if role else "code_pattern",
                    confidence="high" if role in {"sink", "sink_path", "guard_sink"} else "medium",
                    file=str(snippet_item.get("file", "")),
                    line_range=[int(snippet_item.get("start_line", 0)), int(snippet_item.get("end_line", 0))],
                    snippet=snippet,
                    name=str(snippet_item.get("symbol", "")),
                    kind="sensitive_sink",
                )
            )
    for m in re.finditer(r"if\s*\(([^)]*equals[^)]*)\)", code_text):
        expr = m.group(1).strip()
        auth_checks.append(expr)
        seq += 1
        guard_facts.append(
            _fact_item(
                fact_id=f"guard_{seq}",
                fact_type="guard_fact",
                source="if_condition",
                confidence="medium",
                file="",
                line_range=[0, 0],
                snippet=expr,
                kind=_guard_fact_kind(expr),
            )
        )
    has_role_guard_pattern = bool(
        re.search(r"if\s*\([^)]*(isAdmin|hasRole)[^)]*\)", code_text)
        or re.search(r"@(PreAuthorize|Secured)\s*\(", code_text)
        or re.search(r"@[A-Za-z_]\w*(?:Auth|Role|Permission|Access)[A-Za-z_]*\s*(?:\(|$)", code_text)
        or re.search(r"\b(checkPermission|requireRole|authorize)\s*\(", code_text)
        or re.search(r"HttpStatus\.FORBIDDEN", code_text)
    )
    if has_role_guard_pattern:
        auth_checks.append("role_guard")
        seq += 1
        guard_facts.append(
            _fact_item(
                fact_id=f"guard_{seq}",
                fact_type="guard_fact",
                source="annotation_or_forbidden",
                confidence="high",
                file="",
                line_range=[0, 0],
                snippet="role_guard",
                kind="authz_guard",
            )
        )
    if _contains_any_token(_compact_lower(code_text), ["authenticate(", "securitycontext", "jwt", "token", "session"]):
        seq += 1
        guard_facts.append(
            _fact_item(
                fact_id=f"guard_{seq}",
                fact_type="guard_fact",
                source="authn_pattern",
                confidence="medium",
                file="",
                line_range=[0, 0],
                snippet="authn_signal",
                kind="authn_guard",
            )
        )
    for resource in resource_facts[:6]:
        for sink in sink_facts[:6]:
            seq += 1
            path_facts.append(
                {
                    "fact_id": f"path_{seq}",
                    "type": "path_fact",
                    "source": "snippet_proximity",
                    "confidence": "medium",
                    "from_fact_id": str(resource.get("fact_id", "")),
                    "to_fact_id": str(sink.get("fact_id", "")),
                    "relation": "reaches_sink",
                    "file": str(sink.get("file", "")),
                    "line_range": [int((sink.get("line_range") or [0, 0])[0]), int((sink.get("line_range") or [0, 0])[1])],
                    "snippet": str(sink.get("snippet", ""))[:500],
                }
            )
    has_authz_guard_fact = any(str(x.get("kind", "")) in {"authz_guard", "object_level_guard"} for x in guard_facts)
    fact_coverage_flags = [
        bool(subject_facts),
        bool(resource_facts),
        bool(sink_facts),
        has_authz_guard_fact,
    ]
    fact_coverage_rate = round(sum(1 for x in fact_coverage_flags if x) / len(fact_coverage_flags), 4)
    facts = {
        "subject_facts": subject_facts[:16],
        "resource_facts": resource_facts[:16],
        "guard_facts": guard_facts[:20],
        "sink_facts": sink_facts[:16],
        "path_facts": path_facts[:20],
        "facts_ready": bool(subject_facts or resource_facts or guard_facts or sink_facts),
        "fact_coverage_rate": fact_coverage_rate,
        "fallback_regex_used": not bool(subject_facts or resource_facts or guard_facts),
    }
    return {
        "subjects": subjects[:8],
        "resources": resources[:10],
        "owners": owners[:12],
        "actions": sorted(set(actions))[:4],
        "auth_checks": auth_checks[:10],
        "evidence_count": len(subjects) + len(resources) + len(auth_checks),
        "facts": facts,
        "fact_coverage_rate": fact_coverage_rate,
        "fallback_regex_used": bool(facts.get("fallback_regex_used", True)),
        "code_corpus": code_text[:20000],
    }


def _infer_relation_facts(access_context: Dict[str, Any], snippets: List[Dict[str, Any]]) -> Dict[str, Any]:
    snippet_text = "\n\n".join(str(s.get("snippet", "")) for s in snippets)
    code_text = snippet_text if snippet_text.strip() else str(access_context.get("code_corpus", ""))
    compact = _compact_lower(code_text)
    subjects = [str(x.get("name", "")) for x in access_context.get("subjects", [])]
    resources = [str(x.get("name", "")) for x in access_context.get("resources", [])]
    owners = [str(x.get("name", "")) for x in access_context.get("owners", [])]
    actions = [str(x).lower() for x in access_context.get("actions", [])]
    checks = [str(x) for x in access_context.get("auth_checks", [])]
    facts = access_context.get("facts", {})
    if not isinstance(facts, dict):
        facts = {}
    guard_facts = [x for x in facts.get("guard_facts", []) if isinstance(x, dict)]
    subject_facts = [x for x in facts.get("subject_facts", []) if isinstance(x, dict)]
    resource_facts = [x for x in facts.get("resource_facts", []) if isinstance(x, dict)]
    sink_facts = [x for x in facts.get("sink_facts", []) if isinstance(x, dict)]
    guard_kinds = [str(x.get("kind", "")) for x in guard_facts]
    authn_guard_present = any(kind == "authn_guard" for kind in guard_kinds)
    object_level_guard_present = any(kind == "object_level_guard" for kind in guard_kinds)
    authz_guard_present = any(kind in {"authz_guard", "object_level_guard"} for kind in guard_kinds)
    role_check_present = authz_guard_present or any("role_guard" == x for x in checks)
    if not role_check_present:
        for check in checks:
            low = check.lower()
            if "isadmin" in low or "hasrole" in low:
                role_check_present = True
                break
    if not role_check_present and _contains_any_token(compact, ["@preauthorize(", "@secured(", "hasrole(", "isadmin("]):
        role_check_present = True
    ownership_check_present = object_level_guard_present
    for check in checks:
        low = check.lower()
        if "equals" not in low:
            continue
        if any(s and s.lower() in low for s in subjects) and (
            any(r and r.lower() in low for r in resources) or any(o and o.lower() in low for o in owners)
        ):
            ownership_check_present = True
            break
    if not ownership_check_present:
        has_subject_semantic = _contains_any_stem(
            compact,
            ["user", "owner", "principal", "subject", "account", "tenant", "identity"],
        )
        has_resource_semantic = _contains_any_stem(
            compact,
            ["resource", "target", "request", "path", "param", "object", "id"],
        )
        has_compare_semantic = _contains_any_token(compact, ["equals(", "==", "!=", ".eq(", " where ", " and "])
        ownership_check_present = has_subject_semantic and has_resource_semantic and has_compare_semantic
    sensitive_action_present = bool(sink_facts) or ("write" in actions) or ("read" in actions and bool(resources or resource_facts)) or _contains_any_token(
        compact,
        [
            "save(",
            "update(",
            "delete(",
            "remove(",
            "reset(",
            "setrole(",
            "setadmin(",
            "create(",
            "add(",
            "insert(",
            "grant(",
            "assign(",
            "findbyid(",
            "getbyid(",
            "detail(",
            "profile(",
            "download(",
            "dofilter(",
            "authmanager.auth(",
            "authenticate(",
        ],
    )
    untrusted_source_present = any(
        token in compact
        for token in ["getheader(", "getuseragent(", "request.getheader(", "getrequesturi(", "getparameter(", "getquerystring("]
    )
    trust_compare_present = _contains_any_token(
        compact,
        ["startswith(", "equals(", "contains(", "==null", "!=null", "isempty(", "isblank(", "length()==0", "length() == 0"],
    )
    allow_positions = [m.start() for m in re.finditer(r"[a-z_][a-z0-9_]{0,40}\.dofilter\(", compact)]
    allow_pos = min(allow_positions) if allow_positions else -1
    if_pos = -1
    if allow_pos >= 0:
        if_positions = [m.start() for m in re.finditer(r"if\(", compact[:allow_pos])]
        if if_positions:
            if_pos = max(if_positions)
    return_pos = compact.find("return;", allow_pos) if allow_pos >= 0 else -1
    allow_branch_present = (
        allow_pos >= 0
        and if_pos >= 0
        and (allow_pos - if_pos) <= 320
        and return_pos > allow_pos
        and (return_pos - allow_pos) <= 320
    )
    auth_marker_positions = [
        compact.find(token)
        for token in [
            "isannotationpresent(secured.class)",
            "@preauthorize",
            "authorize(",
            "authenticate(",
            "checkpermission(",
        ]
        if compact.find(token) >= 0
    ]
    auth_marker_after_allow = bool(auth_marker_positions) and any(pos > allow_pos >= 0 for pos in auth_marker_positions)
    auth_marker_before_allow = bool(auth_marker_positions) and any(0 <= pos < allow_pos for pos in auth_marker_positions)
    allow_before_auth = allow_pos >= 0 and (not auth_marker_positions or not auth_marker_before_allow)
    pre_auth_allow_on_untrusted_input = (
        untrusted_source_present
        and trust_compare_present
        and allow_branch_present
        and (auth_marker_after_allow or allow_before_auth)
    )
    guard_dominates_sink = "unknown"
    deny_positions = [compact.find(x) for x in ["forbidden", "status(httpstatus.forbidden)", "returnfailed"] if compact.find(x) >= 0]
    deny_pos = min(deny_positions) if deny_positions else -1
    deny_if_pos = compact.rfind("if(", 0, deny_pos) if deny_pos >= 0 else -1
    if deny_pos >= 0 and deny_if_pos >= 0 and (deny_pos - deny_if_pos) <= 320:
        guard_dominates_sink = "true"
    elif ownership_check_present or role_check_present:
        guard_dominates_sink = "partial"
    if guard_dominates_sink == "true":
        authz_guard_present = True
        role_check_present = True
    if pre_auth_allow_on_untrusted_input:
        guard_dominates_sink = "unknown"
        authz_guard_present = False
        role_check_present = False
    high_value_read_present = (
        "read" in actions
        and _contains_any_stem(compact, ["list", "find", "query", "search", "page", "all", "export", "download"])
        and _contains_any_stem(compact, ["user", "account", "order", "profile", "detail", "record", "data"])
    )
    if high_value_read_present:
        sensitive_action_present = True
    fact_subject_identified = bool(subject_facts) or bool(subjects)
    fact_resource_identified = bool(resource_facts) or bool(resources)
    fact_sink_identified = bool(sink_facts) or sensitive_action_present
    fact_guard_identified = bool(authz_guard_present or object_level_guard_present)
    fact_coverage_rate = float(access_context.get("fact_coverage_rate", facts.get("fact_coverage_rate", 0.0)) or 0.0)
    if fact_coverage_rate <= 0.0:
        fact_coverage_rate = round(
            sum(1 for x in [fact_subject_identified, fact_resource_identified, fact_sink_identified, fact_guard_identified] if x)
            / 4.0,
            4,
        )
    fallback_regex_used = bool(access_context.get("fallback_regex_used", facts.get("fallback_regex_used", False)))
    if not fallback_regex_used and not guard_facts and bool(checks):
        fallback_regex_used = True
    token_source_present = _contains_any_token(
        compact,
        ["access_token", "cookie", "jwts.parser", "authorization", "bearer", "claims.get("],
    )
    jwt_claim_guard_present = _contains_any_token(compact, ["claims.get(", "isadmin", "jwt"])
    host_header_guard_present = _contains_any_token(compact, ['getheader("host"', "host.contains(", "x-forwarded-host", "servername"])
    email_identity_guard_present = _contains_any_token(compact, ["email", "extractusername(", "tom_email", "sendmail"])
    session_subject_source_present = _contains_any_token(compact, ["session", "getvalue(", "setvalue(", "usersessiondata"])
    current_username_annotation_present = _contains_any_token(compact, ["@currentusername", "authentication.getname()", "securitycontext"])
    return {
        "subject_identified": fact_subject_identified,
        "resource_id_user_controlled": fact_resource_identified,
        "owner_reference_present": bool(owners),
        "ownership_check_present": ownership_check_present,
        "role_check_present": role_check_present,
        "guard_present": authz_guard_present or ownership_check_present or role_check_present,
        "authn_guard_present": authn_guard_present,
        "authz_guard_present": authz_guard_present,
        "object_level_guard_present": object_level_guard_present,
        "guard_dominates_sink": guard_dominates_sink,
        "sensitive_action_present": fact_sink_identified,
        "pre_auth_allow_on_untrusted_input": pre_auth_allow_on_untrusted_input,
        "fact_coverage_rate": fact_coverage_rate,
        "fallback_regex_used": fallback_regex_used,
        "fact_based_inference": bool(guard_facts or subject_facts or resource_facts or sink_facts),
        "token_source_present": token_source_present,
        "jwt_claim_guard_present": jwt_claim_guard_present,
        "host_header_guard_present": host_header_guard_present,
        "email_identity_guard_present": email_identity_guard_present,
        "session_subject_source_present": session_subject_source_present,
        "current_username_annotation_present": current_username_annotation_present,
    }


def _build_gating_decision(relation_facts: Dict[str, Any], guard_evidence_state: str) -> Dict[str, Any]:
    blockers: List[str] = []
    guard_state = guard_evidence_state if guard_evidence_state in {"present", "absent", "unknown"} else "unknown"
    if relation_facts.get("resource_id_user_controlled") and guard_state == "absent":
        blockers.append("资源ID可控但未识别到所有权/角色校验")
    if relation_facts.get("sensitive_action_present") and guard_state == "absent":
        blockers.append("敏感动作缺少明确授权守卫")
    if guard_state == "unknown":
        blockers.append("授权守卫状态未知，需要优先补充授权证据")
    if relation_facts.get("pre_auth_allow_on_untrusted_input"):
        blockers.append("检测到基于可伪造输入的预鉴权放行路径")
    ready = len(blockers) == 0
    return {
        "ready_for_decision": ready,
        "quality": "high" if ready else "low",
        "blockers": blockers[:6],
        "guard_evidence_state": guard_state,
    }


def _build_rule_decision(access_context: Dict[str, Any], relation_facts: Dict[str, Any], gating_decision: Dict[str, Any]) -> Dict[str, Any]:
    auth_evidence: List[str] = []
    missing_checks: List[str] = []
    if relation_facts.get("ownership_check_present"):
        auth_evidence.append("检测到主体与资源标识一致性校验")
    if relation_facts.get("role_check_present"):
        auth_evidence.append("检测到角色/权限相关校验")
    verdict = "non-vuln"
    risk_level = "low"
    rationale = "规则层未发现明确越权证据。"
    if relation_facts.get("pre_auth_allow_on_untrusted_input"):
        verdict = "vuln"
        risk_level = "high"
        auth_evidence.append("检测到可控输入参与信任判断并在鉴权前直通放行")
        missing_checks.append("禁止仅凭客户端可伪造输入触发信任放行")
        missing_checks.append("在放行前执行服务端不可伪造的鉴权校验")
        rationale = "入口存在由可控输入驱动的预鉴权放行分支，且后续鉴权标记位于放行分支之后，形成可绕过路径。"
    elif (
        relation_facts.get("sensitive_action_present")
        and relation_facts.get("resource_id_user_controlled")
        and gating_decision.get("guard_evidence_state") == "absent"
        and relation_facts.get("guard_dominates_sink") != "true"
    ):
        verdict = "vuln"
        risk_level = "high"
        missing_checks.append("缺少基于所有权或角色的授权校验")
        rationale = "资源标识受请求控制且存在敏感操作，但未检测到有效授权守卫。"
    elif (
        relation_facts.get("sensitive_action_present")
        and relation_facts.get("resource_id_user_controlled")
        and gating_decision.get("guard_evidence_state") == "unknown"
    ):
        verdict = "vuln"
        risk_level = "high"
        missing_checks.append("授权守卫证据不足，且敏感操作与可控资源标识同时存在")
        missing_checks.append("补充对象级所有权绑定或明确角色授权证据")
        rationale = "资源标识受请求控制且存在敏感操作，但授权守卫状态未知，按高风险越权嫌疑处理。"
    elif (
        relation_facts.get("sensitive_action_present")
        and relation_facts.get("authn_guard_present")
        and not relation_facts.get("authz_guard_present")
    ):
        verdict = "vuln"
        risk_level = "high"
        missing_checks.append("仅存在认证证据，缺少可验证授权证据")
        missing_checks.append("补充角色/权限或对象级授权检查")
        rationale = "仅检测到认证相关守卫，未发现授权守卫，且存在敏感操作，按越权高风险处理。"
    elif (
        relation_facts.get("sensitive_action_present")
        and relation_facts.get("guard_present")
        and relation_facts.get("guard_dominates_sink") != "true"
        and relation_facts.get("resource_id_user_controlled")
    ):
        verdict = "vuln"
        risk_level = "high"
        missing_checks.append("现有守卫未形成对敏感 sink 的有效支配")
        missing_checks.append("将授权校验前移并确保未通过校验时阻断执行")
        rationale = "检测到守卫但其对敏感执行路径支配关系不足，存在绕过或失效风险。"
    elif relation_facts.get("ownership_check_present") or relation_facts.get("role_check_present"):
        verdict = "non-vuln"
        risk_level = "low" if relation_facts.get("guard_dominates_sink") == "true" else "medium"
        rationale = "检测到访问控制守卫，且未发现明确可绕过路径。"
    if not gating_decision.get("ready_for_decision", True):
        missing_checks.extend([str(x) for x in gating_decision.get("blockers", [])][:4])
        if verdict == "non-vuln":
            risk_level = "medium"
            rationale = f"{rationale} 证据尚不完整，建议结合模型进一步验证。"
        elif verdict == "vuln" and gating_decision.get("guard_evidence_state") == "unknown":
            rationale = f"{rationale} 关键漏洞模式已命中，但仍建议补充上下游证据以提高置信度。"
    if not auth_evidence:
        auth_evidence = ["规则层未识别到强授权证据"]
    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "auth_evidence": auth_evidence[:6],
        "missing_checks": missing_checks[:6],
        "poc_payload": "构造跨用户资源标识请求并观察是否被拒绝",
        "rationale": rationale,
        "confidence": "high" if verdict == "vuln" or relation_facts.get("guard_present") else "medium",
    }


def _build_rule_decision_r4(
    *,
    relation_facts: Dict[str, Any],
    retrieval_coverage: Dict[str, Any],
    base_rule_decision: Dict[str, Any],
) -> Dict[str, Any]:
    high_conf_guard_hit = bool(retrieval_coverage.get("high_conf_guard_hit", False))
    high_conf_hit_count = int(retrieval_coverage.get("high_conf_hit_count", 0))
    avg_hit_score = float(retrieval_coverage.get("avg_hit_score", 0.0))
    path_evidence_count = int(retrieval_coverage.get("path_evidence_count", 0))
    has_sensitive_neighbor = bool(retrieval_coverage.get("has_sensitive_neighbor", False))
    pre_auth_allow = bool(relation_facts.get("pre_auth_allow_on_untrusted_input", False))
    guard_present = bool(relation_facts.get("guard_present", False)) or high_conf_guard_hit
    sensitive_present = bool(relation_facts.get("sensitive_action_present", False)) or has_sensitive_neighbor
    resource_controlled = bool(relation_facts.get("resource_id_user_controlled", False))
    structure_guard_ok = guard_present and (path_evidence_count > 0 or avg_hit_score >= 0.45)
    strong_vuln = pre_auth_allow or (
        sensitive_present
        and resource_controlled
        and not guard_present
        and high_conf_hit_count >= 2
        and avg_hit_score >= 0.58
    )
    verdict = "non-vuln"
    risk_level = "low"
    rationale = "R4低误报规则：守卫证据充足或风险证据不足，维持非漏洞。"
    missing_checks: List[str] = []
    auth_evidence: List[str] = []
    if structure_guard_ok:
        auth_evidence.append("检索层提供高置信守卫/路径证据，满足安全条件还原")
    if strong_vuln:
        verdict = "vuln"
        risk_level = "high"
        rationale = "命中高置信漏洞结构证据（含预鉴权放行或可控资源+敏感路径缺守卫）。"
        missing_checks.extend(["补充对象级授权守卫并确保支配敏感路径", "消除预鉴权放行旁路"])
    elif not structure_guard_ok and sensitive_present:
        verdict = "non-vuln"
        risk_level = "medium"
        rationale = "存在敏感路径但结构证据不完备，交由大模型复核。"
    elif structure_guard_ok:
        verdict = "non-vuln"
        risk_level = "low"
        rationale = "已还原完整安全条件，规则层不判漏洞。"
    escalate_to_llm = (
        verdict == "non-vuln"
        and (
            risk_level == "medium"
            or pre_auth_allow
            or str(base_rule_decision.get("verdict", "")).strip().lower() == "vuln"
        )
    )
    if not auth_evidence:
        auth_evidence = [str(base_rule_decision.get("auth_evidence", ["规则层未识别到强授权证据"])[0])]
    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "auth_evidence": auth_evidence[:6],
        "missing_checks": missing_checks[:6],
        "poc_payload": str(base_rule_decision.get("poc_payload", "构造跨用户资源标识请求并观察是否被拒绝")),
        "rationale": rationale,
        "confidence": "high" if (strong_vuln or structure_guard_ok) else "medium",
        "escalate_to_llm": escalate_to_llm,
        "llm_rebuttal_hints": [
            "验证守卫是否支配敏感路径",
            "验证上游会话/过滤器约束可绕过性",
            "验证入口参数到敏感操作的可达性与约束一致性",
        ],
        "scorecard": {
            "high_conf_guard_hit": high_conf_guard_hit,
            "high_conf_hit_count": high_conf_hit_count,
            "avg_hit_score": round(avg_hit_score, 4),
            "path_evidence_count": path_evidence_count,
            "sensitive_present": sensitive_present,
            "resource_controlled": resource_controlled,
            "pre_auth_allow": pre_auth_allow,
        },
    }


def _parse_local_context_json(raw_output: str) -> Dict[str, Any]:
    obj = _extract_json_object(raw_output)
    subjects = obj.get("subjects", [])
    resources = obj.get("resources", [])
    owners = obj.get("owners", [])
    actions = obj.get("actions", [])
    guards = obj.get("guards", [])
    if not isinstance(subjects, list):
        subjects = []
    if not isinstance(resources, list):
        resources = []
    if not isinstance(owners, list):
        owners = []
    if not isinstance(actions, list):
        actions = []
    if not isinstance(guards, list):
        guards = []
    return {
        "subjects": subjects[:8],
        "resources": resources[:10],
        "owners": owners[:12],
        "actions": [str(x) for x in actions][:6],
        "auth_checks": [str(x) for x in guards][:10],
    }


def _merge_access_context(base: Dict[str, Any], aug: Dict[str, Any]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {
        "subjects": list(base.get("subjects", [])),
        "resources": list(base.get("resources", [])),
        "owners": list(base.get("owners", [])),
        "actions": list(base.get("actions", [])),
        "auth_checks": list(base.get("auth_checks", [])),
        "facts": dict(base.get("facts", {})) if isinstance(base.get("facts", {}), dict) else {},
        "fact_coverage_rate": float(base.get("fact_coverage_rate", 0.0) or 0.0),
        "fallback_regex_used": bool(base.get("fallback_regex_used", False)),
    }
    for key in ["subjects", "resources", "owners"]:
        seen = {f"{str(x.get('name', '')).lower()}|{str(x.get('source', '')).lower()}" for x in merged.get(key, []) if isinstance(x, dict)}
        for item in aug.get(key, []):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            source = str(item.get("source", "LOCAL_LLM")).strip() or "LOCAL_LLM"
            confidence = str(item.get("confidence", "medium")).strip().lower()
            if confidence not in {"low", "medium", "high"}:
                confidence = "medium"
            sig = f"{name.lower()}|{source.lower()}"
            if sig in seen:
                continue
            seen.add(sig)
            merged[key].append({"name": name, "source": source, "confidence": confidence})
    merged["actions"] = sorted({str(x) for x in (merged.get("actions", []) + aug.get("actions", [])) if str(x)})[:6]
    merged["auth_checks"] = list(dict.fromkeys([str(x) for x in (merged.get("auth_checks", []) + aug.get("auth_checks", [])) if str(x)]))[:12]
    merged["evidence_count"] = len(merged.get("subjects", [])) + len(merged.get("resources", [])) + len(merged.get("auth_checks", []))
    return merged


def _filter_augmented_context(aug: Dict[str, Any], corpus_text: str) -> Dict[str, Any]:
    filtered = dict(aug)
    checks: List[str] = []
    low = corpus_text.lower()
    for raw in [str(x).strip() for x in aug.get("auth_checks", [])]:
        if not raw:
            continue
        marker = raw.lower()
        if marker == "role_guard":
            has_role_guard_pattern = bool(
                re.search(r"if\s*\([^)]*(isAdmin|hasRole)[^)]*\)", corpus_text)
                or re.search(r"@(PreAuthorize|Secured)\s*\(", corpus_text)
                or re.search(r"HttpStatus\.FORBIDDEN", corpus_text)
            )
            if has_role_guard_pattern:
                checks.append(raw)
            continue
        if marker in low or any(k in marker for k in ["equals", "hasrole", "isadmin", "forbidden"]):
            checks.append(raw)
    filtered["auth_checks"] = checks[:10]
    return filtered


def _local_context_augment(state: AgentState) -> Dict[str, Any]:
    docs = state.get("code_context_docs", [])
    if not docs:
        return {"enabled": True, "attempted": False, "error": "no_code_context_docs"}
    runtime_model = str(state.get("model", ""))
    client_name = type(state.get("client")).__name__
    corpus_text = "\n\n".join(str(s.get("snippet", "")) for s in state.get("code_snippets", [])) + "\n\n" + "\n".join([str(x) for x in docs[:6]])
    fallback_prompt = f"""你是代码安全上下文抽取器。请从输入中提取访问控制语义事实，只输出JSON对象。
字段:
{{
  "subjects":[{{"name":"变量名","source":"CURRENT_USERNAME|SESSION|JWT|SECURITY_CONTEXT|LOCAL_LLM","confidence":"low|medium|high"}}],
  "resources":[{{"name":"变量名","source":"REQUEST_PARAM|REQUEST_BODY|PATH|LOCAL_LLM","confidence":"low|medium|high"}}],
  "owners":[{{"name":"变量名","source":"DB|SESSION|CODE_SYMBOL|LOCAL_LLM","confidence":"low|medium|high"}}],
  "actions":["read|write|delete|admin"],
  "guards":["原始代码中的关键校验表达式"]
}}
要求:
1) 仅根据输入代码和上下文抽取，不要臆测不存在的变量；
2) 缺失就返回空数组；
3) guards 必须是代码里出现的真实判断表达式片段；
3) 不输出额外文本。

入口: {state.get("entry_symbol","")}
已有静态上下文: {json.dumps(state.get("access_context", {}), ensure_ascii=False)}
检索上下文:
{chr(10).join([str(x)[:1200] for x in docs[:6]])}
"""
    prompt = render_prompt(
        "local_context_augment",
        {
            "entry_symbol": state.get("entry_symbol", ""),
            "access_context_json": json.dumps(state.get("access_context", {}), ensure_ascii=False),
            "code_context_docs_joined": chr(10).join([str(x)[:1200] for x in docs[:6]]),
        },
        fallback=fallback_prompt,
    )
    try:
        resp = state["client"].generate(model=runtime_model, prompt=prompt, temperature=0.0)
        raw = str(resp.get("response", ""))
        parsed = _filter_augmented_context(_parse_local_context_json(raw), corpus_text=corpus_text)
        merged = _merge_access_context(state.get("access_context", {}), parsed)
        return {
            "enabled": True,
            "attempted": True,
            "model": runtime_model,
            "client": client_name,
            "raw_output": raw[:1500],
            "parsed_context": parsed,
            "merged_context": merged,
            "error": "",
        }
    except Exception as exc:
        return {
            "enabled": True,
            "attempted": True,
            "model": runtime_model,
            "client": client_name,
            "raw_output": "",
            "parsed_context": {},
            "merged_context": state.get("access_context", {}),
            "error": str(exc),
        }


def _build_decide_prompt(state: AgentState) -> str:
    tool_history_text = "\n".join(
        [
            json.dumps(
                {
                    "round": item.get("round", 0),
                    "tool_name": item.get("tool_name", ""),
                    "status": item.get("status", ""),
                    "error_code": item.get("error_code", ""),
                    "summary": item.get("summary", {}),
                },
                ensure_ascii=False,
            )
            for item in state.get("tool_history", [])[-4:]
        ]
    )
    if not tool_history_text:
        tool_history_text = "无"
    analysis_notes_text = "\n".join(
        [
            json.dumps(
                {
                    "round": item.get("round", 0),
                    "tool_name": item.get("tool_name", ""),
                    "assessment": item.get("assessment", ""),
                    "risk_signal": item.get("risk_signal", "unknown"),
                    "need_more_context": item.get("need_more_context", True),
                    "next_focus_symbols": item.get("next_focus_symbols", []),
                },
                ensure_ascii=False,
            )
            for item in state.get("analysis_notes", [])[-4:]
        ]
    )
    if not analysis_notes_text:
        analysis_notes_text = "无"
    
    # Add critic history to prompt
    critic_feedback_text = ""
    if state.get("critic_history"):
        critic_feedback_text = "\n\n来自 Critic 的审核反馈 (必须重视):\n" + "\n".join(
            [
                f"- Round {item.get('round')}: [{item.get('decision')}] {item.get('critique')}"
                for item in state.get("critic_history", [])
            ]
        )

    snippets = state["code_snippets"]
    snippet_text = "\n\n".join(
        [
            f"[{idx + 1}] file={s.get('file','')}, symbol={s.get('symbol','')}\n{_clip_text(str(s.get('snippet','')), 1000)}"
            for idx, s in enumerate(snippets[:2])
        ]
    )
    tools_schema = json.dumps(state.get("tools_schema", []), ensure_ascii=False)
    semantic_state = json.dumps(
        {
            "access_context": state.get("access_context", {}),
            "relation_facts": state.get("relation_facts", {}),
            "missing_fact_types": state.get("missing_fact_types", []),
            "missing_fact_strategy": state.get("missing_fact_strategy", {}),
            "gating_decision": state.get("gating_decision", {}),
            "rule_decision": state.get("rule_decision", {}),
            "local_context_aug": {
                "attempted": bool(state.get("local_context_aug", {}).get("attempted", False)),
                "error": str(state.get("local_context_aug", {}).get("error", ""))[:160],
            },
        },
        ensure_ascii=False,
    )
    fallback_prompt = f"""你是应用安全审计助手。你必须仅输出一个 JSON 对象，且 action 只能是 tool 或 final。

可用工具定义如下：
{tools_schema}

当前状态：
- entry_symbol: {state["entry_symbol"]}
- round: {state.get("round", 0)} / {state.get("max_rounds", 0)}
- tool_calls: {state.get("tool_calls", 0)} / {state.get("tool_budget", 0)}
- 已发生错误码: {state.get("error_codes", [])}
- 可计算语义层: {semantic_state}

最近工具调用记录：
{tool_history_text}

最近工具语义分析：
{analysis_notes_text}{critic_feedback_text}

代码片段：
{snippet_text}

协议要求：
1) 目标：只关注越权（IDOR/BAC）漏洞。忽略 SQLi/XSS/Weak-Crypto 等其他问题。
2) 信任边界：Session/Context 中的身份信息是可信的，不需要怀疑其来源。
2.1) 硬约束：认证成功仅证明身份，不构成对象级授权证据。不得仅因登录态、Token 校验、全局认证拦截器存在就判定授权充分。
3) 入口点上下文约束（Critical）：
   - 必须严格以 entry_symbol 为唯一分析起点。
   - 严禁假设“如果该函数被其他路径调用”的场景。我们只评估当前指定入口点的调用链安全性。
   - 如果 entry_symbol 已经实施了有效的鉴权（如 @PreAuthorize, SecurityUtil.checkPermission()），则其内部调用的所有子函数（Helper Methods）均视为在安全上下文中执行。
4) 安全属性继承原则（Control Flow Dominance）：
   - 上游函数的安全检查（Guard）自动覆盖下游函数。
   - 只要调用链路上游存在有效的阻断逻辑（如 if (!isAuthorized) return），下游函数即使“裸奔”（无检查）也是安全的。
   - 不要因为底层函数（如 utils/helpers/repository）缺乏检查就判定为漏洞，必须结合完整调用链判断。
4.1) 若 rule_decision 中存在 escalate_to_llm=true，必须优先执行“规则驳回/确认”复核：
   - 先验证守卫是否支配敏感路径；
   - 再验证上游/session约束是否可绕过；
   - 再验证参数到敏感操作的可达性。
4.2) 硬约束：仅当规则层给出高置信守卫证据（high_conf_guard_hit=true 且 guard_dominates_sink=true）且当前证据无法给出明确 bypass 证据链（如 pre_auth_allow 命中、守卫未支配敏感路径且可控资源可达）时，禁止输出 verdict=vuln。
4.3) 若 semantic_state 中存在 missing_fact_types，优先按 missing_fact_strategy.strategy_terms 调用 rag_auth_query 补齐证据后再终判。
5) 若需要更多证据，输出：
{{
  "action":"tool",
  "tool_name":"lookup_symbol|trace_call|read_symbol|read_symbol_batch|read_file_chunk|package_context|auth_lookup|rag_auth_query",
  "arguments":{{}},
  "reason":"..."
}}
6) 若证据足够，输出：
{{
  "action":"final",
  "verdict":"vuln|non-vuln",
  "risk_level":"high|medium|low",
  "auth_evidence":["..."],
  "missing_checks":["..."],
  "poc_payload":"...",
  "rationale":"..."
}}
7) 不允许输出额外文本。
8) action=tool 时必须包含 tool_name 与 arguments。
9) action=final 时必须包含 verdict、risk_level、rationale。"""
    return render_prompt(
        "agent_decide",
        {
            "tools_schema_json": tools_schema,
            "entry_symbol": state["entry_symbol"],
            "round": state.get("round", 0),
            "max_rounds": state.get("max_rounds", 0),
            "tool_calls": state.get("tool_calls", 0),
            "tool_budget": state.get("tool_budget", 0),
            "error_codes": state.get("error_codes", []),
            "semantic_state_json": semantic_state,
            "tool_history_text": tool_history_text,
            "analysis_notes_text": analysis_notes_text,
            "critic_feedback_text": critic_feedback_text,
            "snippet_text": snippet_text,
        },
        fallback=fallback_prompt,
    )


def _extract_action_json(raw_output: str) -> Dict[str, Any]:
    obj = _extract_json_object(raw_output)
    if not isinstance(obj, dict):
        raise ValueError("action payload must be dict")
    return obj


def _build_budget_constrained_final_prompt(state: AgentState, reason: str) -> str:
    snippet_text = "\n\n".join(
        [
            f"[{idx + 1}] file={s.get('file','')}, symbol={s.get('symbol','')}\n{_clip_text(str(s.get('snippet','')), 1000)}"
            for idx, s in enumerate(state.get("code_snippets", [])[:2])
        ]
    )
    semantic_state = json.dumps(
        {
            "access_context": state.get("access_context", {}),
            "relation_facts": state.get("relation_facts", {}),
            "missing_fact_types": state.get("missing_fact_types", []),
            "missing_fact_strategy": state.get("missing_fact_strategy", {}),
            "gating_decision": state.get("gating_decision", {}),
            "rule_decision": state.get("rule_decision", {}),
            "local_context_aug": {
                "attempted": bool(state.get("local_context_aug", {}).get("attempted", False)),
                "error": str(state.get("local_context_aug", {}).get("error", ""))[:160],
            },
        },
        ensure_ascii=False,
    )
    return f"""你是应用安全审计助手。当前工具预算/轮次限制已触发，禁止继续申请工具调用。

任务：基于现有证据，直接给出最终结论。

当前状态：
- entry_symbol: {state.get("entry_symbol", "")}
- 触发原因: {reason}
- 已发生错误码: {state.get("error_codes", [])}
- 可计算语义层: {semantic_state}

代码片段：
{snippet_text}

仅允许输出一个JSON对象，格式必须为：
{{
  "action":"final",
  "verdict":"vuln|non-vuln",
  "risk_level":"high|medium|low",
  "auth_evidence":["..."],
  "missing_checks":["..."],
  "poc_payload":"...",
  "rationale":"..."
}}
不允许输出tool，不允许输出额外文本。"""


def _build_forced_final_updates(
    state: AgentState,
    error_code: str,
    reason: str,
    decision_trace: List[Dict[str, Any]],
    round_no: int,
) -> Dict[str, Any]:
    prompt = _build_budget_constrained_final_prompt(state, reason)
    fallback_verdict = state.get("rule_decision", {})
    fallback_payload = {
        "verdict": str(fallback_verdict.get("verdict", "non-vuln")),
        "risk_level": str(fallback_verdict.get("risk_level", "low")),
        "auth_evidence": fallback_verdict.get("auth_evidence", []),
        "missing_checks": fallback_verdict.get("missing_checks", []),
        "poc_payload": str(fallback_verdict.get("poc_payload", "")),
        "rationale": str(fallback_verdict.get("rationale", "")) or f"预算受限强制终判：{reason}",
    }
    raw_output = ""
    try:
        response = state["client"].generate(
            model=state["model"],
            prompt=prompt,
            temperature=0.0,
        )
        raw_output = str(response.get("response", ""))
        obj = _extract_action_json(raw_output)
        if str(obj.get("action", "")).strip().lower() == "final":
            fallback_payload = {
                "verdict": str(obj.get("verdict", "")),
                "risk_level": str(obj.get("risk_level", "")),
                "auth_evidence": obj.get("auth_evidence", []),
                "missing_checks": obj.get("missing_checks", []),
                "poc_payload": str(obj.get("poc_payload", "")),
                "rationale": str(obj.get("rationale", "")) or f"预算受限强制终判：{reason}",
            }
    except Exception:
        pass
    updates: Dict[str, Any] = {
        "prompt": prompt,
        "raw_output": raw_output,
        "llm_calls": state["llm_calls"] + 1,
        "error_trace": "",
        "pending_action": {"action": "critic"},
        "pending_verdict": fallback_payload,
    }
    updates.update(_append_error_code(state, error_code))
    decision_trace.append(
        {
            "round": round_no,
            "action": "forced_final",
            "error_code": error_code,
            "reason": reason,
        }
    )
    updates["decision_trace"] = decision_trace
    return updates


def _append_error_code(state: AgentState, code: str) -> Dict[str, Any]:
    existing = [str(x) for x in state.get("error_codes", [])]
    if code not in existing:
        existing.append(code)
    return {"error_codes": existing}


def _has_model_exception(error_codes: List[str]) -> bool:
    marks = set(error_codes)
    return "AGT_DECIDE_001" in marks


def _has_bootstrap_evidence_unavailable(error_codes: List[str]) -> bool:
    marks = set(error_codes)
    return "AGT_BOOT_003" in marks or "AGT_BOOT_001" in marks or "AGT_BOOT_002" in marks


def _fallback_reason_category(error_codes: List[str]) -> str:
    marks = set(error_codes)
    if "AGT_DECIDE_001" in marks:
        return "model_exception"
    if "AGT_BUDGET_001" in marks or "AGT_BUDGET_002" in marks:
        return "budget_exhausted"
    if "AGT_TOOL_004" in marks:
        return "tool_execution_error"
    if "AGT_DECIDE_002" in marks or "AGT_DECIDE_003" in marks:
        return "decision_protocol_invalid"
    if "AGT_FINAL_001" in marks or "AGT_FINAL_002" in marks:
        return "finalize_validation_failed"
    if _has_bootstrap_evidence_unavailable(error_codes):
        return "bootstrap_evidence_unavailable"
    return "unknown"


def _fallback_prefix_by_category(category: str) -> str:
    if category == "model_exception":
        return "模型异常，使用规则决策降级输出"
    if category == "bootstrap_evidence_unavailable":
        return "入口补证据不足，使用规则决策降级输出"
    if category == "budget_exhausted":
        return "工具预算或轮次耗尽，使用规则决策降级输出"
    if category == "tool_execution_error":
        return "工具执行异常，使用规则决策降级输出"
    if category == "decision_protocol_invalid":
        return "决策协议不符合约束，使用规则决策降级输出"
    if category == "finalize_validation_failed":
        return "终判结果校验失败，使用规则决策降级输出"
    return "流程异常，使用规则决策降级输出"


def _text_has_bypass_tokens(text: str) -> bool:
    low = str(text or "").lower()
    markers = [
        "bypass",
        "绕过",
        "pre_auth_allow",
        "提前放行",
        "guard_dominates_sink=false",
        "guard_dominates_sink=partial",
        "守卫未支配",
        "未通过校验仍可执行",
    ]
    return any(m in low for m in markers)


def _has_explicit_bypass_evidence(
    relation_facts: Dict[str, Any],
    proposed_payload: Dict[str, Any] | None = None,
) -> bool:
    if bool(relation_facts.get("pre_auth_allow_on_untrusted_input", False)):
        return True
    guard_dom = str(relation_facts.get("guard_dominates_sink", "")).strip().lower()
    sensitive = bool(relation_facts.get("sensitive_action_present", False))
    resource_ctrl = bool(relation_facts.get("resource_id_user_controlled", False))
    guard_present = bool(relation_facts.get("guard_present", False))
    if sensitive and resource_ctrl and guard_dom in {"false", "partial"} and not guard_present:
        return True
    if isinstance(proposed_payload, dict):
        text_supported = sensitive and resource_ctrl and guard_dom in {"false", "partial", "unknown"}
        texts = [str(proposed_payload.get("rationale", ""))]
        texts.extend([str(x) for x in proposed_payload.get("auth_evidence", [])])
        texts.extend([str(x) for x in proposed_payload.get("missing_checks", [])])
        if text_supported and _text_has_bypass_tokens("\n".join(texts)):
            return True
    return False


def _repair_action_json(client: LLMClient, model: str, raw_output: str) -> Dict[str, Any] | None:
    repair_prompt = f"""将下面文本修复为一个严格JSON对象，字段仅保留 action/tool_name/arguments/reason/verdict/risk_level/auth_evidence/missing_checks/poc_payload/rationale。
要求：不能新增解释文字；若无法修复则输出空对象 {{}}。

原始文本：
{_clip_text(str(raw_output), 3000)}
"""
    try:
        resp = client.generate(model=model, prompt=repair_prompt, temperature=0.0)
        obj = _extract_action_json(str(resp.get("response", "")))
        if isinstance(obj, dict) and obj:
            return obj
    except Exception:
        return None
    return None


def _clip_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars]


def _snippet_has_auth_marker(snippet: str) -> bool:
    low = snippet.lower()
    for marker in ["preauthorize", "currentusername", "authorize", "permission", "role", "forbidden", "auth"]:
        if marker in low:
            return True
    return False


def _tool_payload_data(result: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    if "data" in result and isinstance(result.get("data"), dict):
        return result.get("data", {})
    return result


def _build_path_id(tool_name: str, item: Dict[str, Any], index: int) -> str:
    if not isinstance(item, dict):
        return f"{tool_name}:path:{index}"
    raw_path_id = str(item.get("path_id", "")).strip()
    if raw_path_id:
        return raw_path_id
    symbol_id = str(item.get("symbol_id", "")).strip()
    line_range = item.get("line_range", [])
    if isinstance(line_range, list) and len(line_range) >= 2:
        line_token = f"{int(line_range[0])}-{int(line_range[1])}"
    else:
        line_token = "0-0"
    base = symbol_id or str(item.get("file", "")).strip() or "unknown"
    return f"{tool_name}:{base}:{line_token}:{index}"


def _extract_result_path_ids(tool_name: str, result: Dict[str, Any]) -> List[str]:
    payload = _tool_payload_data(result)
    ids: List[str] = []
    if tool_name == "trace_call":
        for idx, item in enumerate(payload.get("paths", [])[:10], start=1):
            if isinstance(item, dict):
                ids.append(_build_path_id(tool_name, item, idx))
    elif tool_name == "auth_lookup":
        for idx, item in enumerate(payload.get("evidence", [])[:10], start=1):
            if isinstance(item, dict):
                ids.append(_build_path_id(tool_name, item, idx))
    elif tool_name == "rag_auth_query":
        for idx, item in enumerate(payload.get("hits", [])[:10], start=1):
            if isinstance(item, dict):
                ids.append(_build_path_id(tool_name, item, idx))
    return list(dict.fromkeys(ids))


def _build_evidence_graph_from_result(tool_name: str, result: Dict[str, Any]) -> Dict[str, Any]:
    payload = _tool_payload_data(result)
    existing_graph = payload.get("evidence_graph", {})
    if isinstance(existing_graph, dict) and existing_graph:
        return existing_graph
    paths: List[Dict[str, Any]] = []
    if tool_name == "trace_call":
        for idx, path in enumerate(payload.get("paths", [])[:10], start=1):
            if not isinstance(path, dict):
                continue
            evidence = []
            for node in path.get("nodes", [])[:4]:
                if not isinstance(node, dict):
                    continue
                evidence.append(
                    {
                        "file": str(node.get("file", "")),
                        "line_range": [int(node.get("start_line", 0)), int(node.get("end_line", 0))],
                        "snippet": _clip_text(str(node.get("snippet", "")), 1200),
                        "symbol_id": str(node.get("symbol_id", "")),
                    }
                )
            paths.append({"path_id": _build_path_id(tool_name, path, idx), "evidence": evidence})
    elif tool_name == "auth_lookup":
        for idx, item in enumerate(payload.get("evidence", [])[:10], start=1):
            if not isinstance(item, dict):
                continue
            paths.append(
                {
                    "path_id": _build_path_id(tool_name, item, idx),
                    "evidence": [
                        {
                            "file": str(item.get("file", "")),
                            "line_range": item.get("line_range", []),
                            "snippet": _clip_text(str(item.get("snippet", "")), 1200),
                            "symbol_id": str(item.get("symbol_id", "")),
                        }
                    ],
                }
            )
    elif tool_name == "rag_auth_query":
        for idx, item in enumerate(payload.get("hits", [])[:10], start=1):
            if not isinstance(item, dict):
                continue
            paths.append(
                {
                    "path_id": _build_path_id(tool_name, item, idx),
                    "evidence": [
                        {
                            "file": str(item.get("file", "")),
                            "line_range": item.get("line_range", []),
                            "snippet": _clip_text(str(item.get("snippet", "")), 1200),
                            "symbol_id": str(item.get("symbol_id", "")),
                        }
                    ],
                }
            )
    return {
        "nodes": [],
        "edges": [],
        "paths": paths,
        "coverage": {
            "entry_present": bool(payload.get("entry_present", False)),
            "has_auth_neighbor": bool(payload.get("has_auth_neighbor", False)),
            "has_sensitive_neighbor": bool(payload.get("has_sensitive_neighbor", False)),
            "authz_impl_seen": bool(payload.get("authz_impl_seen", False)),
            "path_evidence_count": len(paths),
            "path_ids": [str(x.get("path_id", "")) for x in paths if isinstance(x, dict)],
        },
    }


def _merge_evidence_graph(base: Dict[str, Any], delta: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base) if isinstance(base, dict) else {}
    base_paths = merged.get("paths", [])
    merged_paths: Dict[str, Dict[str, Any]] = {}
    for item in base_paths if isinstance(base_paths, list) else []:
        if isinstance(item, dict):
            pid = str(item.get("path_id", "")).strip()
            if pid:
                merged_paths[pid] = dict(item)
    delta_paths = delta.get("paths", [])
    for item in delta_paths if isinstance(delta_paths, list) else []:
        if not isinstance(item, dict):
            continue
        pid = str(item.get("path_id", "")).strip()
        if not pid:
            continue
        merged_paths[pid] = dict(item)
    merged["nodes"] = merged.get("nodes", []) if isinstance(merged.get("nodes", []), list) else []
    merged["edges"] = merged.get("edges", []) if isinstance(merged.get("edges", []), list) else []
    merged["paths"] = list(merged_paths.values())
    coverage = dict(merged.get("coverage", {})) if isinstance(merged.get("coverage", {}), dict) else {}
    delta_cov = delta.get("coverage", {})
    if isinstance(delta_cov, dict):
        for key in ["entry_present", "has_auth_neighbor", "has_sensitive_neighbor", "authz_impl_seen"]:
            coverage[key] = bool(coverage.get(key, False) or bool(delta_cov.get(key, False)))
    coverage["path_ids"] = [str(x.get("path_id", "")) for x in merged["paths"] if isinstance(x, dict) and str(x.get("path_id", "")).strip()]
    coverage["path_evidence_count"] = len(coverage["path_ids"])
    merged["coverage"] = coverage
    return merged


def _summarize_tool_result(tool_name: str, result: Dict[str, Any]) -> Dict[str, Any]:
    result = _tool_payload_data(result)
    if tool_name == "lookup_symbol":
        matches = result.get("matches", [])
        top_ids = [str(x.get("symbol_id", "")) for x in matches[:3] if isinstance(x, dict)]
        return {"match_count": len(matches), "top_symbol_ids": top_ids, "truncated": bool(result.get("truncated", False))}
    if tool_name == "trace_call":
        paths = result.get("paths", [])
        top_conf = 0.0
        top_head = ""
        if paths and isinstance(paths[0], dict):
            top_conf = float(paths[0].get("resolution_confidence", 0.0))
            call_path = paths[0].get("call_path", [])
            if isinstance(call_path, list):
                top_head = " -> ".join([str(x) for x in call_path[:3]])
        path_ids = _extract_result_path_ids(tool_name, result)
        depth_eval = result.get("trace_depth_eval", {})
        if not isinstance(depth_eval, dict):
            depth_eval = {}
        return {
            "path_count": int(result.get("path_count", len(paths))),
            "top_confidence": round(top_conf, 3),
            "top_path_head": top_head,
            "path_ids": path_ids,
            "path_evidence_count": len(path_ids),
            "trace_depth_eval": depth_eval,
        }
    if tool_name == "read_symbol":
        symbol = result.get("symbol", {})
        snippet = str(result.get("snippet", ""))
        return {
            "symbol_id": str(symbol.get("symbol_id", "")) if isinstance(symbol, dict) else "",
            "snippet_len": len(snippet),
            "truncated": bool(result.get("truncated", False)),
            "has_auth_marker": _snippet_has_auth_marker(snippet),
        }
    if tool_name == "read_symbol_batch":
        items = result.get("items", [])
        auth_hits = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            if _snippet_has_auth_marker(str(item.get("snippet", ""))):
                auth_hits += 1
        return {"item_count": len(items), "auth_hit_count": auth_hits}
    if tool_name == "read_file_chunk":
        snippet = str(result.get("snippet", ""))
        return {
            "file": str(result.get("file", "")),
            "snippet_len": len(snippet),
            "truncated": bool(result.get("truncated", False)),
            "has_auth_marker": _snippet_has_auth_marker(snippet),
        }
    if tool_name == "auth_lookup":
        evidence = result.get("evidence", [])
        path_ids = _extract_result_path_ids(tool_name, result)
        return {
            "evidence_count": len(evidence),
            "authz_impl_seen": bool(result.get("authz_impl_seen", False)),
            "has_auth_neighbor": bool(result.get("has_auth_neighbor", False)),
            "has_sensitive_neighbor": bool(result.get("has_sensitive_neighbor", False)),
            "path_ids": path_ids,
            "path_evidence_count": len(path_ids),
        }
    if tool_name == "rag_auth_query":
        coverage_delta = result.get("coverage_delta", {})
        hits = result.get("hits", [])
        compact_hits: List[Dict[str, Any]] = []
        chunk_type_hits: Dict[str, int] = {}
        score_values: List[float] = []
        high_conf_hit_count = 0
        for item in hits[:10]:
            if not isinstance(item, dict):
                continue
            score = float(item.get("score", 0.0))
            score_values.append(score)
            if score >= 0.6:
                high_conf_hit_count += 1
            chunk_type = str(item.get("chunk_type", "unknown"))
            chunk_type_hits[chunk_type] = chunk_type_hits.get(chunk_type, 0) + 1
            compact_hits.append(
                {
                    "symbol_id": str(item.get("symbol_id", "")),
                    "line_range": item.get("line_range", []),
                    "chunk_type": chunk_type,
                    "score": round(score, 4),
                    "matched_features": [str(x) for x in item.get("matched_features", [])][:6],
                }
            )
        path_ids = _extract_result_path_ids(tool_name, result)
        return {
            "rag_hit_count": int(result.get("rag_hit_count", 0)),
            "adopted_hits": int(result.get("adopted_hits", 0)),
            "matched_features": [str(x) for x in result.get("matched_features", [])][:8],
            "matched_feature_count": len(result.get("matched_features", [])),
            "coverage_delta": coverage_delta if isinstance(coverage_delta, dict) else {},
            "hits": compact_hits,
            "avg_hit_score": round(sum(score_values) / len(score_values), 4) if score_values else 0.0,
            "high_conf_hit_count": high_conf_hit_count,
            "chunk_type_hits": chunk_type_hits,
            "path_ids": path_ids,
            "path_evidence_count": len(path_ids),
        }
    if tool_name == "package_context":
        blocks = result.get("blocks", [])
        preview = ""
        if blocks:
            preview = _clip_text(str(blocks[0]).replace("\n", " "), 200)
        return {"block_count": int(result.get("block_count", len(blocks))), "first_block_preview": preview}
    keys = sorted([str(k) for k in result.keys()]) if isinstance(result, dict) else []
    return {"result_keys": keys[:8]}


def _compact_tool_payload_for_reflection(tool_name: str, result: Dict[str, Any]) -> Dict[str, Any]:
    result = _tool_payload_data(result)
    if tool_name == "trace_call":
        compact_paths: List[Dict[str, Any]] = []
        for path in result.get("paths", [])[:2]:
            if not isinstance(path, dict):
                continue
            compact_paths.append(
                {
                    "call_path": path.get("call_path", [])[:5],
                    "resolution_confidence": path.get("resolution_confidence", 0.0),
                }
            )
        return {"path_count": int(result.get("path_count", 0)), "paths_preview": compact_paths}
    if tool_name == "lookup_symbol":
        compact_matches: List[Dict[str, Any]] = []
        for rec in result.get("matches", [])[:3]:
            if not isinstance(rec, dict):
                continue
            compact_matches.append(
                {
                    "symbol_id": rec.get("symbol_id", ""),
                    "file": rec.get("file", ""),
                    "resolution_confidence": rec.get("resolution_confidence", 0),
                }
            )
        return {"match_count": len(result.get("matches", [])), "matches_preview": compact_matches}
    if tool_name == "read_symbol":
        symbol = result.get("symbol", {})
        snippet = _clip_text(str(result.get("snippet", "")), 1200)
        return {
            "symbol_id": symbol.get("symbol_id", "") if isinstance(symbol, dict) else "",
            "file": symbol.get("file", "") if isinstance(symbol, dict) else "",
            "snippet": snippet,
        }
    if tool_name == "read_symbol_batch":
        preview: List[Dict[str, Any]] = []
        for item in result.get("items", [])[:3]:
            if not isinstance(item, dict):
                continue
            preview.append(
                {
                    "symbol_id": item.get("symbol_id", ""),
                    "file": item.get("file", ""),
                    "snippet": _clip_text(str(item.get("snippet", "")), 600),
                }
            )
        return {"item_count": len(result.get("items", [])), "items_preview": preview}
    if tool_name == "read_file_chunk":
        return {
            "file": str(result.get("file", "")),
            "line_range": [int(result.get("start_line", 0)), int(result.get("end_line", 0))],
            "snippet": _clip_text(str(result.get("snippet", "")), 900),
        }
    if tool_name == "auth_lookup":
        preview: List[Dict[str, Any]] = []
        for item in result.get("evidence", [])[:3]:
            if not isinstance(item, dict):
                continue
            preview.append(
                {
                    "symbol_id": item.get("symbol_id", ""),
                    "file": item.get("file", ""),
                    "reason": item.get("reason", ""),
                }
            )
        return {"evidence_count": len(result.get("evidence", [])), "evidence_preview": preview}
    if tool_name == "rag_auth_query":
        preview: List[Dict[str, Any]] = []
        for item in result.get("hits", [])[:3]:
            if not isinstance(item, dict):
                continue
            preview.append(
                {
                    "symbol_id": item.get("symbol_id", ""),
                    "file": item.get("file", ""),
                    "line_range": item.get("line_range", []),
                    "chunk_type": item.get("chunk_type", ""),
                    "score": item.get("score", 0.0),
                    "matched_features": item.get("matched_features", []),
                }
            )
        return {
            "rag_hit_count": int(result.get("rag_hit_count", 0)),
            "adopted_hits": int(result.get("adopted_hits", 0)),
            "hits_preview": preview,
        }
    if tool_name == "package_context":
        blocks = [_clip_text(str(x), 500) for x in result.get("blocks", [])[:2]]
        return {"block_count": int(result.get("block_count", 0)), "blocks_preview": blocks}
    return {"keys": sorted([str(k) for k in result.keys()])[:8]}


def _extract_evidence_snippets(tool_name: str, result: Dict[str, Any], max_items: int = 2) -> List[Dict[str, Any]]:
    result = _tool_payload_data(result)
    evidence: List[Dict[str, Any]] = []
    if tool_name == "read_symbol":
        symbol = result.get("symbol", {})
        snippet = _clip_text(str(result.get("snippet", "")), 1200)
        if snippet and isinstance(symbol, dict):
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(symbol.get("symbol_id", "")),
                    "file": str(symbol.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "read_symbol_batch":
        for item in result.get("items", [])[:max_items]:
            if not isinstance(item, dict):
                continue
            snippet = _clip_text(str(item.get("snippet", "")), 1200)
            if not snippet:
                continue
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(item.get("symbol_id", "")),
                    "file": str(item.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "read_file_chunk":
        snippet = _clip_text(str(result.get("snippet", "")), 1200)
        if snippet:
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(result.get("file", "")),
                    "file": str(result.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "auth_lookup":
        for item in result.get("evidence", [])[:max_items]:
            if not isinstance(item, dict):
                continue
            snippet = _clip_text(str(item.get("snippet", "")), 1200)
            if not snippet:
                continue
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(item.get("symbol_id", "")),
                    "file": str(item.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "rag_auth_query":
        for item in result.get("hits", [])[:max_items]:
            if not isinstance(item, dict):
                continue
            snippet = _clip_text(str(item.get("snippet", "")), 1200)
            if not snippet:
                continue
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(item.get("symbol_id", "")),
                    "file": str(item.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "trace_call":
        paths = result.get("paths", [])
        for path in paths[:max_items]:
            if not isinstance(path, dict):
                continue
            for node in path.get("nodes", [])[:2]:
                if not isinstance(node, dict):
                    continue
                snippet = _clip_text(str(node.get("snippet", "")), 900)
                if not snippet:
                    continue
                evidence.append(
                    {
                        "source_tool": tool_name,
                        "symbol_id": str(node.get("symbol_id", "")),
                        "file": str(node.get("file", "")),
                        "snippet": snippet,
                    }
                )
    elif tool_name == "lookup_symbol":
        matches = result.get("matches", [])
        for rec in matches[:max_items]:
            if not isinstance(rec, dict):
                continue
            snippet = _clip_text(str(rec.get("snippet", "")), 800)
            if not snippet:
                continue
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": str(rec.get("symbol_id", "")),
                    "file": str(rec.get("file", "")),
                    "snippet": snippet,
                }
            )
    elif tool_name == "package_context":
        blocks = result.get("blocks", [])
        for block in blocks[:max_items]:
            text = str(block)
            if "snippet:" not in text:
                continue
            symbol_match = re.search(r"symbol_id:\s*(.+)", text)
            file_match = re.search(r"file:\s*(.+)", text)
            snippet_part = text.split("snippet:", 1)[-1]
            snippet_part = snippet_part.split("=========================", 1)[0]
            snippet = _clip_text(snippet_part.strip(), 900)
            if not snippet:
                continue
            evidence.append(
                {
                    "source_tool": tool_name,
                    "symbol_id": symbol_match.group(1).strip() if symbol_match else "",
                    "file": file_match.group(1).strip() if file_match else "",
                    "snippet": snippet,
                }
            )
    return evidence[:max_items]


def _build_tool_reflection_prompt(
    state: AgentState,
    tool_name: str,
    arguments: Dict[str, Any],
    summary: Dict[str, Any],
    compact_payload: Dict[str, Any],
    candidate_evidence: List[Dict[str, Any]],
) -> str:
    candidate_lines: List[str] = []
    for idx, item in enumerate(candidate_evidence[:4], start=1):
        candidate_lines.append(
            json.dumps(
                {
                    "candidate_id": f"E{idx}",
                    "symbol_id": item.get("symbol_id", ""),
                    "file": item.get("file", ""),
                    "snippet": _clip_text(str(item.get("snippet", "")), 700),
                },
                ensure_ascii=False,
            )
        )
    if not candidate_lines:
        candidate_lines.append("无候选证据片段")
    fallback_prompt = f"""你是安全审计决策压缩器。请基于本轮工具输出，给出下一步最小化行动建议。

入口符号: {state.get("entry_symbol", "")}
本轮工具: {tool_name}
本轮参数: {json.dumps(arguments, ensure_ascii=False)}
本轮摘要: {json.dumps(summary, ensure_ascii=False)}
工具预览: {json.dumps(compact_payload, ensure_ascii=False)}

候选证据片段:
{chr(10).join(candidate_lines)}

过滤器指令：
1. 忽略仅包含 Getter/Setter/ToString 的代码。
2. 忽略 DTO/VO 数据转换逻辑，除非涉及权限字段（如 role, isAdmin）。
3. 重点保留：鉴权注解（@PreAuthorize）、Session读取、ID比较逻辑。

严格输出一个 JSON：
{{
  "assessment":"一句话判断本轮发现",
  "risk_signal":"high|medium|low|unknown",
  "semantic_impact":"changed|unchanged|unknown",
  "need_more_context": true|false,
  "next_focus_symbols":["建议下轮优先查看的符号ID或关键词，最多3个"],
  "selected_evidence_ids":["E1","E2"]
}}
不允许输出任何额外文本。"""
    return render_prompt(
        "tool_reflection",
        {
            "entry_symbol": state.get("entry_symbol", ""),
            "tool_name": tool_name,
            "arguments_json": json.dumps(arguments, ensure_ascii=False),
            "summary_json": json.dumps(summary, ensure_ascii=False),
            "compact_payload_json": json.dumps(compact_payload, ensure_ascii=False),
            "candidate_lines": chr(10).join(candidate_lines),
        },
        fallback=fallback_prompt,
    )


def _reflect_tool_result(
    state: AgentState,
    tool_name: str,
    arguments: Dict[str, Any],
    summary: Dict[str, Any],
    compact_payload: Dict[str, Any],
    candidate_evidence: List[Dict[str, Any]],
) -> Dict[str, Any]:
    prompt = _build_tool_reflection_prompt(
        state=state,
        tool_name=tool_name,
        arguments=arguments,
        summary=summary,
        compact_payload=compact_payload,
        candidate_evidence=candidate_evidence,
    )
    try:
        response = state["client"].generate(
            model=state["model"],
            prompt=prompt,
            temperature=state["temperature"],
        )
        obj = _extract_action_json(str(response.get("response", "")))
    except Exception:
        return {
            "assessment": f"{tool_name}已执行，建议继续补充上下文。",
            "risk_signal": "unknown",
            "semantic_impact": "unknown",
            "need_more_context": True,
            "next_focus_symbols": [],
            "selected_evidence_ids": [],
        }
    risk_signal = str(obj.get("risk_signal", "unknown")).lower()
    if risk_signal not in {"high", "medium", "low", "unknown"}:
        risk_signal = "unknown"
    semantic_impact = str(obj.get("semantic_impact", "unknown")).lower()
    if semantic_impact not in {"changed", "unchanged", "unknown"}:
        semantic_impact = "unknown"
    selected_ids = [str(x) for x in obj.get("selected_evidence_ids", []) if isinstance(x, str)][:2]
    return {
        "assessment": _clip_text(str(obj.get("assessment", "")), 220),
        "risk_signal": risk_signal,
        "semantic_impact": semantic_impact,
        "need_more_context": bool(obj.get("need_more_context", True)),
        "next_focus_symbols": [str(x) for x in obj.get("next_focus_symbols", [])][:3],
        "selected_evidence_ids": selected_ids,
    }


def _merge_evidence(existing: List[Dict[str, Any]], incoming: List[Dict[str, Any]], max_items: int = 4) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()
    for item in existing + incoming:
        symbol_id = str(item.get("symbol_id", ""))
        file_path = str(item.get("file", ""))
        snippet = str(item.get("snippet", ""))
        key = (symbol_id, file_path, snippet[:120])
        if key in seen:
            continue
        seen.add(key)
        merged.append(
            {
                "source_tool": str(item.get("source_tool", "")),
                "symbol_id": symbol_id,
                "file": file_path,
                "snippet": _clip_text(snippet, 1200),
            }
        )
        if len(merged) >= max_items:
            break
    return merged


def _render_evidence_docs(evidence_snippets: List[Dict[str, Any]]) -> List[str]:
    docs: List[str] = []
    for item in evidence_snippets:
        docs.append(
            json.dumps(
                {
                    "source_tool": item.get("source_tool", ""),
                    "symbol_id": item.get("symbol_id", ""),
                    "file": item.get("file", ""),
                    "snippet": item.get("snippet", ""),
                },
                ensure_ascii=False,
            )
        )
    return docs


def _doc_payload(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    text = str(raw or "").strip()
    if text.startswith("{") and text.endswith("}"):
        try:
            payload = json.loads(text)
            if isinstance(payload, dict):
                return payload
        except Exception:
            pass
    return {"snippet": text}


def _line_range(payload: Dict[str, Any]) -> List[int]:
    line_range = payload.get("line_range", [])
    if isinstance(line_range, list):
        values: List[int] = []
        for item in line_range[:2]:
            try:
                values.append(int(item))
            except Exception:
                continue
        return values
    return []


def _compact_snippet(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip())


def _normalize_evidence_doc(raw: Any, entry_symbol: str = "") -> Dict[str, Any]:
    payload = _doc_payload(raw)
    symbol_id = str(payload.get("symbol_id", payload.get("component", payload.get("symbol", "")))).strip()
    file_path = str(payload.get("file", payload.get("file_path", ""))).strip()
    snippet = _clip_text(str(payload.get("snippet", payload.get("content", raw if isinstance(raw, str) else ""))), 1800)
    reason = str(payload.get("reason", payload.get("relation", payload.get("match_reason", ""))))
    source_tool = str(payload.get("source_tool", payload.get("source", "")))
    evidence_type = str(payload.get("type", payload.get("chunk_type", "unknown")))
    line_range = _line_range(payload)
    matched_features = [str(x) for x in payload.get("matched_features", [])] if isinstance(payload.get("matched_features", []), list) else []
    score = float(payload.get("score", payload.get("confidence", payload.get("resolution_confidence", 0.0))))
    entry_lower = str(entry_symbol or "").lower()
    sid_low = symbol_id.lower()
    file_low = file_path.lower()
    snippet_low = snippet.lower()
    layer = "background"
    if entry_lower and sid_low and (sid_low == entry_lower or sid_low.startswith(entry_lower + "(") or sid_low.endswith("#" + entry_lower.split("#", 1)[-1])):
        layer = "entry_core"
    elif any(x in matched_features for x in ["ownership_compare", "resource_binding", "subject_binding", "object_binding_signal", "sink_signal"]) or any(
        token in snippet_low for token in ["request.getid", "setid(", "targetuid", "updatebyid", "deletebyid", "currents.getuserid"]
    ):
        layer = "data_flow_core"
    elif any(x in matched_features for x in ["authz_signal", "deny_flow_signal"]) or any(
        token in snippet_low for token in ["permission", "authorize", "deny", "forbidden", "acl", "policy"]
    ):
        layer = "authz_core"
    elif any(
        token in snippet_low
        for token in ["@requirerole", "@preauthorize", "@secured", "hasrole", "isadministrator", "ownership", "currentuserid", "userholder.get"]
    ):
        layer = "authz_core"
    elif source_tool in {"recon_upstream"} or evidence_type in {"interceptor", "filter_chain", "security_config"} or (
        "interceptor" in sid_low or "aspect" in sid_low or "filter" in sid_low
    ):
        layer = "authn_or_global_guard"
    signature = "|".join(
        [
            symbol_id,
            file_path,
            ",".join([str(x) for x in line_range]),
            _compact_snippet(snippet)[:260],
        ]
    )
    digest = hashlib.sha1(signature.encode("utf-8")).hexdigest()[:12]
    return {
        "symbol_id": symbol_id,
        "file": file_path,
        "line_range": line_range,
        "snippet": snippet,
        "reason": reason,
        "source_tool": source_tool,
        "type": evidence_type,
        "score": round(score, 4),
        "matched_features": sorted(set(matched_features)),
        "layer": layer,
        "dedup_hash": digest,
    }


def _evidence_dedup_key(doc: Dict[str, Any]) -> str:
    symbol_id = str(doc.get("symbol_id", ""))
    file_path = str(doc.get("file", ""))
    line_range = doc.get("line_range", [])
    line_key = f"{line_range[0]}-{line_range[1]}" if isinstance(line_range, list) and len(line_range) >= 2 else ""
    digest = str(doc.get("dedup_hash", ""))
    return f"{symbol_id}|{file_path}|{line_key}|{digest}"


def _dedup_evidence_docs(docs: List[Any], entry_symbol: str = "") -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()
    for item in docs:
        norm = _normalize_evidence_doc(item, entry_symbol=entry_symbol)
        key = _evidence_dedup_key(norm)
        if key in seen:
            continue
        seen.add(key)
        merged.append(norm)
    return merged


def _layered_docs(docs: List[Dict[str, Any]], limit: int = 24) -> List[Dict[str, Any]]:
    if not docs:
        return []
    max_total = max(1, int(limit))
    by_layer: Dict[str, List[Dict[str, Any]]] = {
        "entry_core": [],
        "data_flow_core": [],
        "authz_core": [],
        "authn_or_global_guard": [],
        "background": [],
    }
    for item in docs:
        layer = str(item.get("layer", "background"))
        if layer not in by_layer:
            layer = "background"
        by_layer[layer].append(item)
    for group in by_layer.values():
        group.sort(key=lambda x: float(x.get("score", 0.0)), reverse=True)
    quotas = {
        "entry_core": max(1, min(4, max_total // 3)),
        "data_flow_core": max(2, min(8, max_total // 3 + 2)),
        "authz_core": max(2, min(6, max_total // 4 + 1)),
        "authn_or_global_guard": max(1, min(3, max_total // 8 + 1)),
        "background": max(1, min(4, max_total // 8 + 1)),
    }
    selected: List[Dict[str, Any]] = []
    layer_counts: Dict[str, int] = {k: 0 for k in by_layer.keys()}
    for name in ["entry_core", "data_flow_core", "authz_core", "authn_or_global_guard", "background"]:
        picked = by_layer.get(name, [])[: quotas[name]]
        selected.extend(picked)
        layer_counts[name] = len(picked)
    if len(selected) < max_total:
        leftovers: List[Dict[str, Any]] = []
        for name in ["entry_core", "data_flow_core", "authz_core", "authn_or_global_guard", "background"]:
            leftovers.extend(by_layer.get(name, [])[quotas[name] :])
        leftovers.sort(key=lambda x: float(x.get("score", 0.0)), reverse=True)
        for item in leftovers:
            if len(selected) >= max_total:
                break
            layer = str(item.get("layer", "background"))
            if layer == "authn_or_global_guard" and layer_counts.get(layer, 0) >= quotas["authn_or_global_guard"]:
                continue
            selected.append(item)
            layer_counts[layer] = layer_counts.get(layer, 0) + 1
    return selected[:max_total]


def _render_evidence_doc(doc: Dict[str, Any]) -> str:
    payload = {
        "layer": str(doc.get("layer", "background")),
        "source_tool": str(doc.get("source_tool", "")),
        "type": str(doc.get("type", "")),
        "symbol_id": str(doc.get("symbol_id", "")),
        "file": str(doc.get("file", "")),
        "line_range": doc.get("line_range", []),
        "score": float(doc.get("score", 0.0)),
        "reason": str(doc.get("reason", "")),
        "matched_features": doc.get("matched_features", []),
        "snippet": str(doc.get("snippet", "")),
    }
    return json.dumps(payload, ensure_ascii=False)


def _merge_docs(
    existing: List[str],
    incoming: List[str],
    limit: int = 24,
    entry_symbol: str = "",
    layered: bool = False,
) -> List[str]:
    merged = _dedup_evidence_docs([str(x) for x in existing] + [str(x) for x in incoming], entry_symbol=entry_symbol)
    selected = _layered_docs(merged, limit=limit) if layered else merged[: max(1, int(limit))]
    return [_render_evidence_doc(x) for x in selected]


def _merge_retrieval_coverage(base: Dict[str, Any], delta: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base) if isinstance(base, dict) else {}
    for key in ["entry_present", "has_auth_neighbor", "has_sensitive_neighbor", "authz_impl_seen"]:
        merged[key] = bool(merged.get(key, False) or bool(delta.get(key, False)))
    merged["rag_hit_count"] = int(merged.get("rag_hit_count", 0)) + int(delta.get("rag_hit_count", 0))
    merged["adopted_hits"] = int(merged.get("adopted_hits", 0)) + int(delta.get("adopted_hits", 0))
    old_features = [str(x) for x in merged.get("matched_features", [])]
    new_features = [str(x) for x in delta.get("matched_features", [])]
    merged["matched_features"] = sorted(set(old_features + new_features))
    merged["high_conf_hit_count"] = int(merged.get("high_conf_hit_count", 0)) + int(delta.get("high_conf_hit_count", 0))
    chunk_type_hits = dict(merged.get("chunk_type_hits", {})) if isinstance(merged.get("chunk_type_hits", {}), dict) else {}
    for key, value in (delta.get("chunk_type_hits", {}) if isinstance(delta.get("chunk_type_hits", {}), dict) else {}).items():
        name = str(key)
        chunk_type_hits[name] = int(chunk_type_hits.get(name, 0)) + int(value)
    merged["chunk_type_hits"] = chunk_type_hits
    merged["high_conf_guard_hit"] = bool(merged.get("high_conf_guard_hit", False) or bool(delta.get("high_conf_guard_hit", False)))
    old_sum = float(merged.get("score_sum", 0.0))
    old_count = int(merged.get("score_count", 0))
    delta_avg = float(delta.get("avg_hit_score", 0.0))
    delta_count = int(delta.get("rag_hit_count", 0))
    new_sum = old_sum + (delta_avg * delta_count)
    new_count = old_count + delta_count
    merged["score_sum"] = round(new_sum, 6)
    merged["score_count"] = new_count
    merged["avg_hit_score"] = round(new_sum / new_count, 4) if new_count > 0 else 0.0
    coverage_delta = delta.get("coverage_delta", {})
    base_delta = merged.get("coverage_delta", {})
    if not isinstance(base_delta, dict):
        base_delta = {}
    if isinstance(coverage_delta, dict):
        merged["coverage_delta"] = {
            "has_auth_neighbor": bool(base_delta.get("has_auth_neighbor", False) or coverage_delta.get("has_auth_neighbor", False)),
            "authz_impl_seen": bool(base_delta.get("authz_impl_seen", False) or coverage_delta.get("authz_impl_seen", False)),
            "has_sensitive_neighbor": bool(base_delta.get("has_sensitive_neighbor", False) or coverage_delta.get("has_sensitive_neighbor", False)),
            "high_conf_guard_hit": bool(base_delta.get("high_conf_guard_hit", False) or coverage_delta.get("high_conf_guard_hit", False)),
        }
    elif base_delta:
        merged["coverage_delta"] = {
            "has_auth_neighbor": bool(base_delta.get("has_auth_neighbor", False)),
            "authz_impl_seen": bool(base_delta.get("authz_impl_seen", False)),
            "has_sensitive_neighbor": bool(base_delta.get("has_sensitive_neighbor", False)),
            "high_conf_guard_hit": bool(base_delta.get("high_conf_guard_hit", False)),
        }
    old_ids = [str(x) for x in merged.get("path_ids", [])]
    new_ids = [str(x) for x in delta.get("path_ids", [])]
    merged["path_ids"] = list(dict.fromkeys(old_ids + new_ids))
    merged["path_evidence_count"] = max(int(merged.get("path_evidence_count", 0)), len(merged["path_ids"]), int(delta.get("path_evidence_count", 0)))
    return merged


def _compute_guard_evidence_state(relation_facts: Dict[str, Any], retrieval_coverage: Dict[str, Any]) -> str:
    if relation_facts.get("authz_guard_present") or relation_facts.get("object_level_guard_present"):
        return "present"
    if relation_facts.get("guard_present") and not relation_facts.get("authn_guard_present"):
        return "present"
    if relation_facts.get("authn_guard_present"):
        return "unknown"
    if bool(retrieval_coverage.get("high_conf_guard_hit", False)):
        return "present"
    if bool(retrieval_coverage.get("authz_impl_seen", False)):
        return "unknown"
    if relation_facts.get("resource_id_user_controlled") and relation_facts.get("sensitive_action_present"):
        return "absent"
    return "unknown"


def _build_missing_fact_plan(
    relation_facts: Dict[str, Any],
    retrieval_coverage: Dict[str, Any],
) -> Dict[str, Any]:
    missing: List[str] = []
    if bool(relation_facts.get("sensitive_action_present", False)) and not bool(relation_facts.get("owner_reference_present", False)):
        missing.append("owner_binding")
    if bool(relation_facts.get("sensitive_action_present", False)) and str(relation_facts.get("guard_dominates_sink", "unknown")) != "true":
        missing.append("guard_dominance")
    if bool(relation_facts.get("token_source_present", False)) and bool(relation_facts.get("jwt_claim_guard_present", False)):
        missing.append("token_trust_boundary")
    if bool(relation_facts.get("host_header_guard_present", False)):
        missing.append("host_header_trust")
    if bool(relation_facts.get("email_identity_guard_present", False)) and not bool(relation_facts.get("current_username_annotation_present", False)):
        missing.append("email_to_subject_binding")
    if bool(relation_facts.get("session_subject_source_present", False)) and not bool(relation_facts.get("current_username_annotation_present", False)):
        missing.append("session_subject_binding")
    if bool(relation_facts.get("pre_auth_allow_on_untrusted_input", False)):
        missing.append("bypass_path_proof")
    if (
        bool(retrieval_coverage.get("high_conf_guard_hit", False))
        and int(retrieval_coverage.get("path_evidence_count", 0)) <= 2
        and float(retrieval_coverage.get("avg_hit_score", 0.0)) < 0.55
    ):
        missing.append("counter_evidence_for_guard")
    strategy_terms_map: Dict[str, List[str]] = {
        "owner_binding": ["ownerId", "principal", "@CurrentUsername", "equals", "userId", "resourceId"],
        "guard_dominance": ["forbidden", "deny", "return", "if", "guard", "authorize", "checkPermission"],
        "token_trust_boundary": ["JWT_PASSWORD", "setSigningKey", "parseClaimsJws", "verify", "signature", "alg"],
        "host_header_trust": ["getHeader(\"Host\")", "X-Forwarded-Host", "serverName", "trusted proxy", "host.contains"],
        "email_to_subject_binding": ["extractUsername", "email", "@CurrentUsername", "account lookup", "owner binding"],
        "session_subject_binding": ["session", "setValue", "getValue", "authenticated-user-id", "upstream"],
        "bypass_path_proof": ["pre_auth_allow", "doFilter", "allow", "return", "branch", "bypass"],
        "counter_evidence_for_guard": ["alternate path", "unguarded sink", "bypass", "call path", "dominance"],
    }
    terms: List[str] = []
    for fact_type in missing:
        terms.extend(strategy_terms_map.get(fact_type, []))
    seen = set()
    merged_terms: List[str] = []
    for term in terms:
        token = str(term).strip()
        if not token:
            continue
        key = token.lower()
        if key in seen:
            continue
        seen.add(key)
        merged_terms.append(token)
    return {"missing_fact_types": missing[:8], "strategy_terms": merged_terms[:24]}


def _rag_query_terms_from_state(state: AgentState) -> List[str]:
    terms: List[str] = []
    entry_symbol = str(state.get("entry_symbol", "")).strip()
    if entry_symbol:
        terms.append(entry_symbol)
        if "#" in entry_symbol:
            cls, method = entry_symbol.split("#", 1)
            terms.append(cls.split(".")[-1])
            terms.append(method.split("(", 1)[0])
    relation = state.get("relation_facts", {})
    if isinstance(relation, dict):
        if bool(relation.get("resource_id_user_controlled", False)):
            terms.extend(["resource", "id", "ownership_compare"])
        if bool(relation.get("sensitive_action_present", False)):
            terms.extend(["sink", "update", "delete", "save"])
        if bool(relation.get("authz_guard_present", False)):
            terms.extend(["authorize", "permission", "role_guard"])
        if bool(relation.get("pre_auth_allow_on_untrusted_input", False)):
            terms.extend(["header", "cookie", "pre_auth_allow"])
    extracted = state.get("extracted_context", {})
    if isinstance(extracted, dict):
        terms.extend([str(x) for x in extracted.get("auth_markers", [])[:8]])
    missing_plan = state.get("missing_fact_strategy", {})
    if isinstance(missing_plan, dict):
        terms.extend([str(x) for x in missing_plan.get("strategy_terms", [])[:16]])
    seen = set()
    merged: List[str] = []
    for term in terms:
        t = str(term).strip()
        if not t:
            continue
        low = t.lower()
        if low in seen:
            continue
        seen.add(low)
        merged.append(t)
    return merged[:18]


def _semantic_snapshot(state: AgentState, reason: str) -> Dict[str, Any]:
    relation_facts = state.get("relation_facts", {})
    retrieval_coverage = state.get("retrieval_coverage", {})
    guard_evidence_state = _compute_guard_evidence_state(relation_facts, retrieval_coverage)
    return {
        "revision": int(state.get("semantic_revision", 0)),
        "reason": reason,
        "retrieval_coverage": retrieval_coverage,
        "guard_evidence_state": guard_evidence_state,
        "missing_fact_types": state.get("missing_fact_types", []),
        "missing_fact_strategy": state.get("missing_fact_strategy", {}),
        "access_context": state.get("access_context", {}),
        "relation_facts": relation_facts,
        "gating_decision": state.get("gating_decision", {}),
        "rule_decision": state.get("rule_decision", {}),
    }


def _method_token(text: str) -> str:
    token = text.strip()
    if "#" in token:
        token = token.split("#", 1)[1]
    if "(" in token:
        token = token.split("(", 1)[0]
    return token.strip()


def _resolve_ref_file(project_root: Path, ref_file: str) -> Path | None:
    if not ref_file:
        return None
    raw = Path(ref_file).expanduser()
    candidates: List[Path] = []
    if raw.is_absolute():
        candidates.append(raw)
    candidates.extend(
        [
            project_root / raw,
            Path.cwd() / raw,
            raw,
        ]
    )
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except Exception:
            continue
        if resolved.exists():
            return resolved
    return None


def _format_context_block(file_path: Path, code_text: str, max_chars: int = 1000) -> str:
    body = code_text.strip()
    if len(body) > max_chars:
        body = body[:max_chars]
    return f"--- Context: {file_path.name} ---\n{body}\n---------------------------------"


def _format_resolved_record(record: Dict[str, Any], snippet: str, call_path: List[str] | None = None) -> str:
    payload: Dict[str, Any] = {
        "symbol_id": record.get("symbol_id", ""),
        "file": record.get("file", ""),
        "line_range": [record.get("start_line", 0), record.get("end_line", 0)],
        "snippet": snippet,
        "resolution_confidence": record.get("resolution_confidence", 0),
    }
    if call_path:
        payload["call_path"] = call_path
    return json.dumps(payload, ensure_ascii=False)


def _entry_symbol_match(entry_symbol: str, symbol_id: str) -> bool:
    entry = entry_symbol.strip().lower()
    sid = symbol_id.strip().lower()
    if not entry or not sid:
        return False
    if sid == entry or sid.startswith(entry + "(") or sid.endswith("#" + entry):
        return True
    method_part = entry.split("#", 1)[-1]
    return sid == method_part or sid.endswith("#" + method_part) or sid.startswith(method_part + "(")


def _candidate_score(rec: Dict[str, Any]) -> float:
    score = float(rec.get("resolution_confidence", 0.0))
    if rec.get("has_auth_marker", False):
        score += 2.0
    if rec.get("has_sensitive_sink", False):
        score += 1.6
    sid = str(rec.get("symbol_id", "")).lower()
    if ("#get" in sid or "#set" in sid) and not rec.get("has_auth_marker", False) and not rec.get("has_sensitive_sink", False):
        score -= 0.3
    return score


def _extract_candidates_from_tool_result(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    result = _tool_payload_data(result)
    extracted: List[Dict[str, Any]] = []
    matches = result.get("matches", [])
    if isinstance(matches, list):
        for item in matches[:12]:
            if isinstance(item, dict):
                extracted.append(dict(item))
    symbol = result.get("symbol", {})
    if isinstance(symbol, dict) and symbol:
        item = dict(symbol)
        if "snippet" in result:
            item["snippet"] = str(result.get("snippet", ""))
        extracted.append(item)
    paths = result.get("paths", [])
    if isinstance(paths, list):
        for p in paths[:6]:
            if not isinstance(p, dict):
                continue
            for node in p.get("nodes", [])[:6]:
                if isinstance(node, dict):
                    extracted.append(dict(node))
    return extracted


def _candidate_has_auth_marker(snippet: str) -> bool:
    low = snippet.lower()
    return any(
        token in low
        for token in [
            "@preauthorize",
            "@secured",
            "currentusername",
            "securitycontext",
            "hasrole",
            "isadmin",
            "forbidden",
            "permission",
            "authorize",
            "session",
            "jwt",
        ]
    )


def _candidate_has_sensitive_sink(snippet: str) -> bool:
    low = snippet.lower()
    return any(token in low for token in ["delete(", "update(", "save(", "setrole(", "setadmin(", "findallusers", "reset("])


def _heuristic_select_candidates(entry_symbol: str, candidates: List[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    if not candidates:
        return []
    target = max(3, min(5, limit))
    selected: List[Dict[str, Any]] = []
    seen = set()
    ranked = sorted(candidates, key=_candidate_score, reverse=True)
    for rec in ranked:
        sid = str(rec.get("symbol_id", ""))
        if not sid:
            continue
        if _entry_symbol_match(entry_symbol, sid):
            selected.append(rec)
            seen.add(sid)
            break
    if not selected:
        selected.append(ranked[0])
        seen.add(str(ranked[0].get("symbol_id", "")))
    for rec in ranked:
        sid = str(rec.get("symbol_id", ""))
        if not sid or sid in seen:
            continue
        if rec.get("has_auth_marker", False):
            selected.append(rec)
            seen.add(sid)
            break
    for rec in ranked:
        sid = str(rec.get("symbol_id", ""))
        if not sid or sid in seen:
            continue
        if rec.get("has_sensitive_sink", False):
            selected.append(rec)
            seen.add(sid)
            break
    for rec in ranked:
        sid = str(rec.get("symbol_id", ""))
        if not sid or sid in seen:
            continue
        selected.append(rec)
        seen.add(sid)
        if len(selected) >= target:
            break
    return selected[:target]


def _bootstrap_seed_flags(selected: List[Dict[str, Any]]) -> Dict[str, bool]:
    neighbors = selected[1:] if len(selected) > 1 else []
    return {
        "has_auth_neighbor": any(bool(x.get("has_auth_marker", False)) for x in neighbors),
        "has_sensitive_neighbor": any(bool(x.get("has_sensitive_sink", False)) for x in neighbors),
    }


def _merge_handoff_trace(state: AgentState, *events: Dict[str, Any]) -> List[Dict[str, Any]]:
    trace = list(state.get("handoff_trace", []))
    for event in events:
        if isinstance(event, dict) and event:
            trace.append(event)
    return trace[-20:]


def _handoff_evidence_snippets(state: AgentState) -> List[Dict[str, Any]]:
    upstream = state.get("upstream_context", {})
    raw = upstream.get("evidence_snippets", []) if isinstance(upstream, dict) else []
    if not isinstance(raw, list):
        return []
    items: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw[:10]):
        if not isinstance(item, dict):
            continue
        file_path = str(item.get("file_path", ""))
        line_range = item.get("line_range", [])
        if not isinstance(line_range, list):
            line_range = []
        snippet = str(item.get("snippet", ""))
        items.append(
            {
                "evidence_id": f"H{idx + 1}",
                "source_tool": "recon_upstream",
                "symbol_id": str(item.get("component", "")),
                "file": file_path,
                "line_range": [int(x) for x in line_range[:2] if str(x).strip().isdigit()],
                "snippet": snippet,
                "reason": str(item.get("match_reason", item.get("relation", ""))),
                "score": float(item.get("confidence", 0.0)),
            }
        )
    return items


def _render_upstream_docs(state: AgentState) -> List[str]:
    upstream = state.get("upstream_context", {})
    if not isinstance(upstream, dict):
        return []
    docs: List[str] = []
    for key in ["filter_chain_candidates", "security_config_refs", "pre_auth_checks"]:
        raw = upstream.get(key, [])
        if not isinstance(raw, list):
            continue
        for item in raw[:6]:
            if not isinstance(item, dict):
                continue
            docs.append(
                json.dumps(
                    {
                        "source": "recon_upstream",
                        "type": str(item.get("type", "")),
                        "component": str(item.get("component", "")),
                        "file": str(item.get("file_path", "")),
                        "line_range": item.get("line_range", []),
                        "relation": str(item.get("relation", "")),
                        "snippet": str(item.get("snippet", "")),
                    },
                    ensure_ascii=False,
                )
            )
    return docs


def evidence_bootstrap_node(state: AgentState) -> Dict[str, Any]:
    if not state.get("entry_evidence_bootstrap_enabled", True):
        return {"bootstrap_context": {"enabled": False, "skipped": "disabled"}}
    recon_selected = state.get("recon_selected_entry", {}) if isinstance(state.get("recon_selected_entry", {}), dict) else {}
    upstream = state.get("upstream_context", {}) if isinstance(state.get("upstream_context", {}), dict) else {}
    handoff_evidence = _handoff_evidence_snippets(state)
    has_upstream_signal = bool(upstream.get("filter_chain_candidates", [])) or bool(upstream.get("security_config_refs", []))
    existing = state.get("code_snippets", [])
    if existing:
        updates = {
            "bootstrap_context": {
                "enabled": True,
                "skipped": "snippets_already_provided",
                "selected_count": len(existing),
            },
            "handoff_trace": _merge_handoff_trace(
                state,
                {
                    "stage": "evidence_bootstrap",
                    "source": "input_snippets",
                    "selected_count": len(existing),
                    "has_upstream_signal": has_upstream_signal,
                },
            ),
        }
        if handoff_evidence:
            updates["evidence_snippets"] = _merge_evidence(list(state.get("evidence_snippets", [])), handoff_evidence, max_items=8)
        return updates
    if recon_selected and str(recon_selected.get("symbol", "")).strip():
        snippet = {
            "file": str(recon_selected.get("file_path", recon_selected.get("file", ""))),
            "symbol": str(recon_selected.get("symbol", state.get("entry_symbol", ""))),
            "snippet": str(recon_selected.get("snippet", "")),
        }
        seed_quality = {
            "has_auth_neighbor": has_upstream_signal,
            "has_sensitive_neighbor": bool(upstream.get("pre_auth_checks", [])),
        }
        updates = {
            "entry_symbol": str(recon_selected.get("symbol", state.get("entry_symbol", ""))) or state.get("entry_symbol", ""),
            "code_snippets": [snippet],
            "bootstrap_context": {
                "enabled": True,
                "attempted": True,
                "candidate_count": len(state.get("recon_context", {}).get("entry_candidates", []))
                if isinstance(state.get("recon_context", {}), dict)
                else 0,
                "selected_count": 1,
                "selected_symbols": [str(snippet.get("symbol", ""))],
                "selection_mode": "recon_handoff",
                "tool_assisted": False,
                "seed_quality": seed_quality,
                "info_codes": [],
            },
            "handoff_trace": _merge_handoff_trace(
                state,
                {
                    "stage": "evidence_bootstrap",
                    "source": "recon_selected_entry",
                    "entry_symbol": str(snippet.get("symbol", "")),
                    "upstream_evidence_count": len(handoff_evidence),
                },
            ),
        }
        if handoff_evidence:
            updates["evidence_snippets"] = _merge_evidence(list(state.get("evidence_snippets", [])), handoff_evidence, max_items=8)
        return updates
    unified_index_path = Path(str(state.get("unified_index_path", ""))).expanduser()
    if not unified_index_path.exists():
        updates = {
            "bootstrap_context": {
                "enabled": True,
                "attempted": False,
                "reason": "unified_index_missing",
                "selected_count": 0,
            }
        }
        updates.update(_append_error_code(state, "AGT_BOOT_001"))
        return updates
    try:
        resolver = load_resolver(unified_index_path=unified_index_path)
        candidates: Dict[str, Dict[str, Any]] = {}
        for rec in resolver.resolve_entry_symbol(state["entry_symbol"], limit=4):
            sid = str(rec.get("symbol_id", ""))
            if sid:
                snippet = str(rec.get("snippet", ""))
                item = dict(rec)
                item["has_auth_marker"] = _candidate_has_auth_marker(snippet)
                item["has_sensitive_sink"] = _candidate_has_sensitive_sink(snippet)
                candidates[sid] = item
        traces = resolver.trace(state["entry_symbol"], hops=2, top_k=3)
        for trace in traces[:8]:
            for node in trace.get("nodes", [])[:4]:
                if not isinstance(node, dict):
                    continue
                sid = str(node.get("symbol_id", ""))
                if not sid:
                    continue
                snippet = str(node.get("snippet", ""))
                item = dict(node)
                item["has_auth_marker"] = _candidate_has_auth_marker(snippet)
                item["has_sensitive_sink"] = _candidate_has_sensitive_sink(snippet)
                prev = candidates.get(sid)
                if not prev or float(item.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
                    candidates[sid] = item
        candidate_list = list(candidates.values())
    except Exception as exc:
        updates = {
            "bootstrap_context": {
                "enabled": True,
                "attempted": False,
                "reason": f"resolver_error:{str(exc)[:200]}",
                "selected_count": 0,
            }
        }
        updates.update(_append_error_code(state, "AGT_BOOT_002"))
        return updates

    if not candidate_list:
        updates = {
            "bootstrap_context": {
                "enabled": True,
                "attempted": False,
                "reason": "no_candidates",
                "selected_count": 0,
            }
        }
        updates.update(_append_error_code(state, "AGT_BOOT_003"))
        return updates

    llm_calls = state.get("llm_calls", 0)
    selection_mode = "structured"
    bootstrap_tool_used = False
    info_codes: List[str] = []
    selected = _heuristic_select_candidates(state["entry_symbol"], candidate_list, limit=5)
    flags = _bootstrap_seed_flags(selected)
    if not flags["has_auth_neighbor"] and not flags["has_sensitive_neighbor"]:
        info_codes.append("AGT_BOOT_004")
        try:
            trace_result = state["tool_registry"].call(
                "trace_call",
                {"entry_symbol": state["entry_symbol"], "hops": 2, "top_k": 4},
                timeout_ms=state["tool_timeout_ms"],
            )
            enriched = _extract_candidates_from_tool_result(trace_result)
            if enriched:
                by_id = {str(c.get("symbol_id", "")): c for c in candidate_list}
                for item in enriched:
                    sid = str(item.get("symbol_id", ""))
                    if not sid:
                        continue
                    snippet = str(item.get("snippet", ""))
                    item["has_auth_marker"] = _candidate_has_auth_marker(snippet)
                    item["has_sensitive_sink"] = _candidate_has_sensitive_sink(snippet)
                    prev = by_id.get(sid)
                    if not prev or float(item.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
                        by_id[sid] = item
                candidate_list = list(by_id.values())
                selected = _heuristic_select_candidates(state["entry_symbol"], candidate_list, limit=5)
                flags = _bootstrap_seed_flags(selected)
                bootstrap_tool_used = True
                selection_mode = "structured_tool_assisted"
        except Exception:
            pass
    snippets: List[Dict[str, Any]] = []
    for rec in selected:
        snippets.append(
            {
                "file": str(rec.get("file", "")),
                "symbol": str(rec.get("symbol_id", rec.get("method_name", ""))),
                "snippet": str(rec.get("snippet", "")),
            }
        )
    updates = {
        "code_snippets": snippets,
        "llm_calls": llm_calls,
        "bootstrap_context": {
            "enabled": True,
            "attempted": True,
            "candidate_count": len(candidate_list),
            "selected_count": len(snippets),
            "selected_symbols": [str(x.get("symbol", "")) for x in snippets],
            "selection_mode": selection_mode,
            "tool_assisted": bootstrap_tool_used,
            "seed_quality": flags,
            "info_codes": info_codes,
        },
    }
    return updates


def input_analysis_node(state: AgentState) -> Dict[str, Any]:
    extracted_context = _extract_context(state["entry_symbol"], state["code_snippets"])
    return {"extracted_context": extracted_context}


def context_entity_node(state: AgentState) -> Dict[str, Any]:
    access_context = _extract_access_context(state)
    return {"access_context": access_context}


def relation_infer_node(state: AgentState) -> Dict[str, Any]:
    relation_facts = _infer_relation_facts(state.get("access_context", {}), state.get("code_snippets", []))
    return {"relation_facts": relation_facts}


def gating_node(state: AgentState) -> Dict[str, Any]:
    guard_evidence_state = _compute_guard_evidence_state(
        state.get("relation_facts", {}),
        state.get("retrieval_coverage", {}),
    )
    gating_decision = _build_gating_decision(state.get("relation_facts", {}), guard_evidence_state)
    base_rule_decision = _build_rule_decision(
        access_context=state.get("access_context", {}),
        relation_facts=state.get("relation_facts", {}),
        gating_decision=gating_decision,
    )
    rule_decision = _build_rule_decision_r4(
        relation_facts=state.get("relation_facts", {}),
        retrieval_coverage=state.get("retrieval_coverage", {}),
        base_rule_decision=base_rule_decision,
    )
    semantic_revision = int(state.get("semantic_revision", 0))
    return {
        "gating_decision": gating_decision,
        "rule_decision": rule_decision,
        "guard_evidence_state": guard_evidence_state,
        "semantic_state": _semantic_snapshot(
            {
                **state,
                "gating_decision": gating_decision,
                "rule_decision": rule_decision,
                "guard_evidence_state": guard_evidence_state,
                "semantic_revision": semantic_revision,
            },
            reason=str(state.get("semantic_refresh_reason", "initial")),
        ),
    }


def local_context_enrich_node(state: AgentState) -> Dict[str, Any]:
    local_aug = _local_context_augment(state)
    merged_context = local_aug.get("merged_context", state.get("access_context", {}))
    updates: Dict[str, Any] = {
        "local_context_aug": local_aug,
        "access_context": merged_context if isinstance(merged_context, dict) else state.get("access_context", {}),
    }
    if local_aug.get("attempted"):
        updates["llm_calls"] = state.get("llm_calls", 0) + 1
    return updates


def context_retrieval_node(state: AgentState) -> Dict[str, Any]:
    reader = CodeReader()
    project_root = Path(state["project_root"]).expanduser().resolve()
    unified_index_path = Path(state["unified_index_path"]).expanduser() if state["unified_index_path"] else Path("")
    queries: List[str] = []
    entry = state["entry_symbol"]
    if "#" in entry:
        class_name, method_name = entry.split("#", 1)
        queries.extend([class_name.strip(), method_name.split("(")[0].strip()])
    queries.extend(state["extracted_context"].get("auth_markers", []))
    code_context_docs: List[str] = []
    if state["unified_index_path"] and unified_index_path.exists():
        try:
            resolver = load_resolver(unified_index_path=unified_index_path)
            resolved_docs = resolver.package_context(state["entry_symbol"], project_root=project_root, max_hops=2, top_k=3)
            code_context_docs.extend(resolved_docs)
            if not resolved_docs:
                entry_candidates = resolver.resolve_entry_symbol(state["entry_symbol"], limit=3)
                for rec in entry_candidates:
                    file_path = _resolve_ref_file(project_root, str(rec.get("file", "")))
                    if not file_path:
                        continue
                    snippet = reader.read_file_snippet(
                        file_path,
                        int(rec.get("start_line", 1)),
                        int(rec.get("end_line", 1)),
                        context_lines=2,
                    )
                    code_context_docs.append(_format_resolved_record(rec, snippet))
        except Exception:
            pass
    if not code_context_docs and state["unified_index_path"] and unified_index_path.exists():
        try:
            resolver = load_resolver(unified_index_path=unified_index_path)
            for q in queries[:8]:
                symbol = _method_token(q)
                if not symbol:
                    continue
                for item in resolver.lookup_symbol(symbol, limit=3):
                    file_path = _resolve_ref_file(project_root, str(item.get("file", "")))
                    if not file_path:
                        continue
                    snippet = reader.read_file_snippet(
                        file_path,
                        int(item.get("start_line", 1)),
                        int(item.get("end_line", 1)),
                        context_lines=2,
                    )
                    code_context_docs.append(_format_resolved_record(item, snippet))
                if code_context_docs:
                    break
        except Exception:
            pass
    if not code_context_docs:
        for q in queries[:8]:
            symbol = _method_token(q)
            if not symbol:
                continue
            defs = reader.find_symbol_definition(project_root, symbol)
            for item in defs[:2]:
                file_path = Path(str(item.get("file", "")))
                line_no = int(item.get("line", 1))
                snippet = reader.read_file_snippet(file_path, line_no, line_no + 40, context_lines=3)
                code_context_docs.append(_format_context_block(file_path, snippet))
            if code_context_docs:
                break
    deduped = list(dict.fromkeys(code_context_docs))
    return {"code_context_docs": deduped[:20]}


def context_retrieval_auth_first_node(state: AgentState) -> Dict[str, Any]:
    baseline = context_retrieval_node(state)
    base_docs = list(baseline.get("code_context_docs", []))
    auth_context_docs: List[str] = []
    retrieval_coverage = {
        "entry_present": bool(state.get("code_snippets", [])),
        "has_auth_neighbor": False,
        "has_sensitive_neighbor": False,
        "authz_impl_seen": False,
        "high_conf_guard_hit": False,
        "rag_hit_count": 0,
        "adopted_hits": 0,
        "matched_features": [],
        "avg_hit_score": 0.0,
        "high_conf_hit_count": 0,
        "chunk_type_hits": {},
        "coverage_delta": {},
    }
    upstream_docs = _render_upstream_docs(state)
    if upstream_docs:
        auth_context_docs.extend(upstream_docs)
        retrieval_coverage["has_auth_neighbor"] = True
        retrieval_coverage["authz_impl_seen"] = False
    if not state.get("auth_first_retrieval_enabled", True):
        merged = _merge_docs(state.get("code_context_docs", []), base_docs, limit=24, entry_symbol=str(state.get("entry_symbol", "")), layered=False)
        return {
            "code_context_docs": merged,
            "auth_context_docs": [],
            "retrieval_coverage": retrieval_coverage,
        }
    if state.get("auth_lookup_enabled", True):
        try:
            exclude_ids = [str(x) for x in retrieval_coverage.get("path_ids", [])[:20]]
            exclude_symbols = [str(x.get("symbol_id", "")) for x in state.get("evidence_snippets", []) if isinstance(x, dict) and str(x.get("symbol_id", "")).strip()]
            auth_result = state["tool_registry"].call(
                "auth_lookup",
                {
                    "entry_symbol": state.get("entry_symbol", ""),
                    "limit": 6,
                    "exclude_path_ids": exclude_ids,
                    "exclude_symbol_ids": exclude_symbols[:20],
                },
                timeout_ms=state.get("tool_timeout_ms", 15000),
            )
            auth_data = _tool_payload_data(auth_result)
            evidence = auth_data.get("evidence", [])
            for item in evidence[:8]:
                if not isinstance(item, dict):
                    continue
                auth_context_docs.append(
                    json.dumps(
                        {
                            "symbol_id": str(item.get("symbol_id", "")),
                            "file": str(item.get("file", "")),
                            "line_range": item.get("line_range", []),
                            "reason": str(item.get("reason", "")),
                            "snippet": str(item.get("snippet", "")),
                        },
                        ensure_ascii=False,
                    )
                )
            retrieval_coverage["has_auth_neighbor"] = bool(auth_data.get("has_auth_neighbor", False))
            retrieval_coverage["has_sensitive_neighbor"] = bool(auth_data.get("has_sensitive_neighbor", False))
            retrieval_coverage["authz_impl_seen"] = bool(auth_data.get("authz_impl_seen", False))
            retrieval_coverage["entry_present"] = bool(auth_data.get("entry_present", retrieval_coverage["entry_present"]))
        except Exception:
            pass
    rag_limit = 12
    missing_fact_strategy = state.get("missing_fact_strategy", {}) if isinstance(state.get("missing_fact_strategy", {}), dict) else {}
    missing_fact_types = [str(x) for x in state.get("missing_fact_types", []) if str(x).strip()]
    rag_top_k = 32 if missing_fact_types else 20
    try:
        rag_terms = _rag_query_terms_from_state(state)
        strategy_terms = [str(x) for x in missing_fact_strategy.get("strategy_terms", []) if str(x).strip()]
        rag_terms = list(dict.fromkeys(rag_terms + strategy_terms[:12]))[:24]
        exclude_path_ids = [str(x) for x in retrieval_coverage.get("path_ids", [])[:20]]
        rag_result = state["tool_registry"].call(
            "rag_auth_query",
            {
                "entry_symbol": state.get("entry_symbol", ""),
                "limit": rag_limit,
                "hops": 2,
                "top_k": rag_top_k,
                "query_terms": rag_terms,
                "query_text": " ".join(rag_terms),
                "exclude_path_ids": exclude_path_ids,
                "unified_index_path": str(state.get("unified_index_path", "")),
            },
            timeout_ms=state.get("tool_timeout_ms", 15000),
        )
        rag_data = _tool_payload_data(rag_result)
        rag_hits = rag_data.get("hits", [])
        coverage_delta_raw = rag_data.get("coverage_delta", {})
        if (
            isinstance(rag_hits, list)
            and len(rag_hits) < 4
            and strategy_terms
        ):
            extra_result = state["tool_registry"].call(
                "rag_auth_query",
                {
                    "entry_symbol": state.get("entry_symbol", ""),
                    "limit": min(8, rag_limit),
                    "hops": 2,
                    "top_k": max(28, rag_top_k),
                    "query_terms": strategy_terms[:18],
                    "query_text": " ".join(strategy_terms[:18]),
                    "exclude_path_ids": exclude_path_ids,
                    "unified_index_path": str(state.get("unified_index_path", "")),
                },
                timeout_ms=state.get("tool_timeout_ms", 15000),
            )
            extra_data = _tool_payload_data(extra_result)
            extra_hits = extra_data.get("hits", [])
            merged_hits: Dict[str, Dict[str, Any]] = {}
            for item in list(rag_hits) + (extra_hits if isinstance(extra_hits, list) else []):
                if not isinstance(item, dict):
                    continue
                key = (
                    f"{item.get('symbol_id','')}|{item.get('file','')}|"
                    f"{(item.get('line_range', [0, 0])[0] if isinstance(item.get('line_range', []), list) and item.get('line_range') else 0)}|"
                    f"{(item.get('line_range', [0, 0])[1] if isinstance(item.get('line_range', []), list) and item.get('line_range') else 0)}"
                )
                old = merged_hits.get(key)
                if old is None or float(item.get("score", 0.0)) > float(old.get("score", 0.0)):
                    merged_hits[key] = item
            rag_hits = list(merged_hits.values())
            rag_hits.sort(key=lambda x: float(x.get("score", 0.0)), reverse=True)
            rag_data["hits"] = rag_hits[:12]
            if not isinstance(coverage_delta_raw, dict):
                coverage_delta_raw = {}
            extra_cov = extra_data.get("coverage_delta", {})
            if isinstance(extra_cov, dict):
                coverage_delta_raw = {
                    "has_auth_neighbor": bool(coverage_delta_raw.get("has_auth_neighbor", False) or extra_cov.get("has_auth_neighbor", False)),
                    "authz_impl_seen": bool(coverage_delta_raw.get("authz_impl_seen", False) or extra_cov.get("authz_impl_seen", False)),
                    "has_sensitive_neighbor": bool(coverage_delta_raw.get("has_sensitive_neighbor", False) or extra_cov.get("has_sensitive_neighbor", False)),
                    "high_conf_guard_hit": bool(coverage_delta_raw.get("high_conf_guard_hit", False) or extra_cov.get("high_conf_guard_hit", False)),
                }
            rag_data["matched_features"] = list(
                dict.fromkeys(
                    [str(x) for x in rag_data.get("matched_features", [])]
                    + [str(x) for x in extra_data.get("matched_features", [])]
                )
            )
            rag_data["adopted_hits"] = max(int(rag_data.get("adopted_hits", 0)), int(extra_data.get("adopted_hits", 0)))
            rag_result["rag_hit_count"] = len(rag_data.get("hits", []))
            rag_data["coverage_delta"] = coverage_delta_raw
        for item in rag_hits[:10]:
            if not isinstance(item, dict):
                continue
            auth_context_docs.append(
                json.dumps(
                    {
                        "symbol_id": str(item.get("symbol_id", "")),
                        "file": str(item.get("file", "")),
                        "line_range": item.get("line_range", []),
                        "chunk_type": str(item.get("chunk_type", "unknown")),
                        "score": float(item.get("score", 0.0)),
                        "matched_features": item.get("matched_features", []),
                        "snippet": str(item.get("snippet", "")),
                    },
                    ensure_ascii=False,
                )
            )
        coverage_delta_raw = rag_data.get("coverage_delta", {})
        high_conf_guard_hit = bool(coverage_delta_raw.get("high_conf_guard_hit", False)) if isinstance(coverage_delta_raw, dict) else False
        if not high_conf_guard_hit:
            high_conf_guard_hit = any(
                float(item.get("score", 0.0)) >= 0.42
                and any(
                    any(tok in str(feat).lower() for tok in {"authz_signal", "object_binding_signal", "deny_flow_signal", "authn_signal", "guard"})
                    for feat in item.get("matched_features", [])
                )
                for item in rag_hits
                if isinstance(item, dict)
            )
        chunk_type_hits: Dict[str, int] = {}
        score_values: List[float] = []
        high_conf_hit_count = 0
        for item in rag_hits:
            if not isinstance(item, dict):
                continue
            chunk_type = str(item.get("chunk_type", "unknown"))
            chunk_type_hits[chunk_type] = chunk_type_hits.get(chunk_type, 0) + 1
            score = float(item.get("score", 0.0))
            score_values.append(score)
            if score >= 0.6:
                high_conf_hit_count += 1
        retrieval_coverage = _merge_retrieval_coverage(
            retrieval_coverage,
            {
                "rag_hit_count": int(rag_result.get("rag_hit_count", 0)),
                "adopted_hits": int(rag_data.get("adopted_hits", 0)),
                "matched_features": rag_data.get("matched_features", []),
                "avg_hit_score": round(sum(score_values) / len(score_values), 4) if score_values else 0.0,
                "high_conf_hit_count": high_conf_hit_count,
                "chunk_type_hits": chunk_type_hits,
                "high_conf_guard_hit": high_conf_guard_hit,
                "coverage_delta": coverage_delta_raw if isinstance(coverage_delta_raw, dict) else {},
                "has_auth_neighbor": bool(rag_data.get("adopted_hits", 0) > 0),
                "authz_impl_seen": bool(rag_data.get("coverage_delta", {}).get("authz_impl_seen", False))
                if isinstance(rag_data.get("coverage_delta", {}), dict)
                else False,
                "has_sensitive_neighbor": bool(rag_data.get("coverage_delta", {}).get("has_sensitive_neighbor", False))
                if isinstance(rag_data.get("coverage_delta", {}), dict)
                else False,
                "path_ids": _extract_result_path_ids("rag_auth_query", rag_data),
                "path_evidence_count": len(_extract_result_path_ids("rag_auth_query", rag_data)),
            },
        )
    except Exception:
        pass
    merged_docs = _merge_docs(
        state.get("code_context_docs", []),
        auth_context_docs + base_docs,
        limit=24,
        entry_symbol=str(state.get("entry_symbol", "")),
        layered=True,
    )
    auth_docs_normalized = _dedup_evidence_docs(auth_context_docs, entry_symbol=str(state.get("entry_symbol", "")))
    return {
        "code_context_docs": merged_docs,
        "auth_context_docs": [_render_evidence_doc(x) for x in _layered_docs(auth_docs_normalized, limit=12)],
        "retrieval_coverage": retrieval_coverage,
    }


def semantic_prepare_node(state: AgentState) -> Dict[str, Any]:
    access_context = _extract_access_context(state)
    upstream_context = state.get("upstream_context", {})
    if isinstance(upstream_context, dict):
        access_context["upstream_guards_hint"] = {
            "filter_chain_count": len(upstream_context.get("filter_chain_candidates", []))
            if isinstance(upstream_context.get("filter_chain_candidates", []), list)
            else 0,
            "security_config_count": len(upstream_context.get("security_config_refs", []))
            if isinstance(upstream_context.get("security_config_refs", []), list)
            else 0,
            "pre_auth_count": len(upstream_context.get("pre_auth_checks", []))
            if isinstance(upstream_context.get("pre_auth_checks", []), list)
            else 0,
        }
    relation_facts = _infer_relation_facts(access_context, state.get("code_snippets", []))
    guard_evidence_state = _compute_guard_evidence_state(
        relation_facts,
        state.get("retrieval_coverage", {}),
    )
    missing_fact_plan = _build_missing_fact_plan(relation_facts, state.get("retrieval_coverage", {}))
    semantic_revision = int(state.get("semantic_revision", 0)) + 1
    interim_state: AgentState = {
        **state,
        "access_context": access_context,
        "relation_facts": relation_facts,
        "guard_evidence_state": guard_evidence_state,
        "missing_fact_types": list(missing_fact_plan.get("missing_fact_types", [])),
        "missing_fact_strategy": dict(missing_fact_plan),
        "semantic_revision": semantic_revision,
    }
    return {
        "access_context": access_context,
        "relation_facts": relation_facts,
        "guard_evidence_state": guard_evidence_state,
        "missing_fact_types": list(missing_fact_plan.get("missing_fact_types", [])),
        "missing_fact_strategy": dict(missing_fact_plan),
        "semantic_revision": semantic_revision,
        "semantic_refresh_reason": "initial_prepare",
        "semantic_state": _semantic_snapshot(interim_state, "initial_prepare"),
    }


def semantic_refresh_decide_node(state: AgentState) -> Dict[str, Any]:
    if not state.get("semantic_refresh_enabled", True):
        return {"semantic_refresh_reason": "disabled", "pending_action": {"action": "budget_guard"}}
    last_tool = {}
    history = state.get("tool_history", [])
    if history:
        last_tool = history[-1]
    reflection = last_tool.get("reflection", {}) if isinstance(last_tool, dict) else {}
    risk_signal = str(reflection.get("risk_signal", "unknown")).lower()
    semantic_impact = str(reflection.get("semantic_impact", "unknown")).lower()
    summary = last_tool.get("summary", {}) if isinstance(last_tool, dict) else {}
    should_refresh = (
        risk_signal in {"high", "medium"}
        or semantic_impact == "changed"
        or bool(summary.get("has_auth_marker", False))
        or int(summary.get("adopted_hits", 0)) > 0
        or int(summary.get("matched_feature_count", 0)) > 0
    )
    reason = "tool_semantic_impact" if should_refresh else "tool_no_semantic_impact"
    action = "semantic_prepare_delta" if should_refresh else "budget_guard"
    return {
        "semantic_refresh_reason": reason,
        "pending_action": {"action": action},
    }


def semantic_prepare_delta_node(state: AgentState) -> Dict[str, Any]:
    evidence_docs = _render_evidence_docs(list(state.get("evidence_snippets", [])))
    merged_docs = _merge_docs(
        state.get("code_context_docs", []),
        evidence_docs,
        limit=24,
        entry_symbol=str(state.get("entry_symbol", "")),
        layered=True,
    )
    access_context = _extract_access_context({**state, "code_context_docs": merged_docs})
    history = state.get("tool_history", [])
    last_tool = history[-1] if history else {}
    summary = last_tool.get("summary", {}) if isinstance(last_tool, dict) else {}
    matched_features = [str(x) for x in summary.get("matched_features", [])]
    rag_hits = summary.get("hits", []) if isinstance(summary.get("hits", []), list) else []
    feature_to_checks = {
        "authz_signal": "authorize/permission check",
        "object_binding_signal": "subject-resource binding check",
        "deny_flow_signal": "deny/forbidden branch",
        "authn_signal": "authentication signal",
        "sink_signal": "sensitive sink operation",
        "annotation_guard": "@PreAuthorize",
        "role_guard": "hasRole",
        "ownership_compare": "ownerId.equals(authUserId)",
        "session_subject": "Session.currentUser",
        "deny_flow": "HttpStatus.FORBIDDEN",
    }
    rag_checks = [feature_to_checks[x] for x in matched_features if x in feature_to_checks]
    for item in rag_hits:
        if not isinstance(item, dict):
            continue
        if float(item.get("score", 0.0)) < 0.6:
            continue
        for feat in item.get("matched_features", []):
            marker = feature_to_checks.get(str(feat))
            if marker:
                rag_checks.append(marker)
    if rag_checks:
        existing_checks = [str(x) for x in access_context.get("auth_checks", [])]
        access_context["auth_checks"] = list(dict.fromkeys(existing_checks + rag_checks))[:12]
    relation_facts = _infer_relation_facts(access_context, state.get("code_snippets", []))
    guard_evidence_state = _compute_guard_evidence_state(
        relation_facts,
        state.get("retrieval_coverage", {}),
    )
    missing_fact_plan = _build_missing_fact_plan(relation_facts, state.get("retrieval_coverage", {}))
    semantic_revision = int(state.get("semantic_revision", 0)) + 1
    interim_state: AgentState = {
        **state,
        "code_context_docs": merged_docs,
        "access_context": access_context,
        "relation_facts": relation_facts,
        "guard_evidence_state": guard_evidence_state,
        "missing_fact_types": list(missing_fact_plan.get("missing_fact_types", [])),
        "missing_fact_strategy": dict(missing_fact_plan),
        "semantic_revision": semantic_revision,
    }
    return {
        "code_context_docs": merged_docs,
        "access_context": access_context,
        "relation_facts": relation_facts,
        "guard_evidence_state": guard_evidence_state,
        "missing_fact_types": list(missing_fact_plan.get("missing_fact_types", [])),
        "missing_fact_strategy": dict(missing_fact_plan),
        "semantic_revision": semantic_revision,
        "semantic_state": _semantic_snapshot(interim_state, str(state.get("semantic_refresh_reason", "delta"))),
        "pending_action": {"action": "budget_guard"},
    }


def knowledge_retrieval_node(state: AgentState) -> Dict[str, Any]:
    if not state.get("knowledge_base_enabled", True):
        return {"knowledge_context_docs": []}
    kb = KnowledgeBase()
    extracted_context = state.get("extracted_context", {})
    keywords: List[str] = []
    
    # Collect keywords from extracted context
    keywords.extend(extracted_context.get("auth_markers", []))
    keywords.extend(extracted_context.get("variable_candidates", []))
    
    # Also scan code snippets for relevant framework keywords if not already present
    code_text = "\n".join([str(s.get("snippet", "")) for s in state.get("code_snippets", [])]).lower()
    framework_keywords = ["shiro", "spring", "security", "interceptor", "filter", "jwt", "oauth"]
    for kw in framework_keywords:
        if kw in code_text and kw not in keywords:
            keywords.append(kw)
            
    docs = kb.retrieve(keywords)
    return {"knowledge_context_docs": docs}


def agent_decide_node(state: AgentState) -> Dict[str, Any]:
    prompt = _build_decide_prompt(state)
    next_round = state.get("round", 0) + 1
    raw_output = ""
    action_obj: Dict[str, Any] | None = None
    llm_calls_used = 0
    last_error = ""
    for _ in range(2):
        try:
            response = state["client"].generate(
                model=state["model"],
                prompt=prompt,
                temperature=state["temperature"],
            )
            llm_calls_used += 1
            raw_output = str(response.get("response", ""))
            try:
                action_obj = _extract_action_json(raw_output)
                break
            except Exception as parse_exc:
                repaired = _repair_action_json(state["client"], state["model"], raw_output)
                if repaired is not None:
                    llm_calls_used += 1
                    action_obj = repaired
                    break
                last_error = f"parse_failed:{parse_exc}"
                continue
        except Exception as exc:
            last_error = str(exc)
            continue
    if action_obj is None:
        updates: Dict[str, Any] = {
            "prompt": prompt,
            "raw_output": raw_output[:2000],
            "llm_calls": state["llm_calls"] + max(1, llm_calls_used),
            "retry_count": state["retry_count"] + 1,
            "error_trace": last_error or "agent_decide_no_valid_json",
            "round": next_round,
            "pending_action": {"action": "retry_decide"},
        }
        updates.update(_append_error_code(state, "AGT_DECIDE_001"))
        trace = list(state.get("decision_trace", []))
        trace.append(
            {
                "round": next_round,
                "action": "retry",
                "error_code": "AGT_DECIDE_001",
                "reason": (last_error or "agent_decide_no_valid_json")[:400],
            }
        )
        updates["decision_trace"] = trace
        if updates["retry_count"] >= state["max_retries"]:
            updates["pending_action"] = {"action": "fallback"}
        return updates

    action = str(action_obj.get("action", "")).strip().lower()
    decision_trace = list(state.get("decision_trace", []))
    base_updates: Dict[str, Any] = {
        "prompt": prompt,
        "raw_output": raw_output,
        "llm_calls": state["llm_calls"] + max(1, llm_calls_used),
        "error_trace": "",
        "round": next_round,
        "retry_count": 0,
    }
    if not action:
        base_updates["pending_action"] = {"action": "retry_decide"}
        base_updates["retry_count"] = state["retry_count"] + 1
        base_updates.update(_append_error_code(state, "AGT_DECIDE_002"))
        decision_trace.append(
            {"round": next_round, "action": "retry", "error_code": "AGT_DECIDE_002", "raw_output": raw_output[:400]}
        )
        base_updates["decision_trace"] = decision_trace
        if base_updates["retry_count"] >= state["max_retries"]:
            base_updates["pending_action"] = {"action": "fallback"}
        return base_updates
    if action not in {"tool", "final"}:
        base_updates["pending_action"] = {"action": "fallback"}
        base_updates.update(_append_error_code(state, "AGT_DECIDE_003"))
        decision_trace.append(
            {"round": next_round, "action": "fallback", "error_code": "AGT_DECIDE_003", "raw_output": raw_output[:400]}
        )
        base_updates["decision_trace"] = decision_trace
        return base_updates
    if action == "tool":
        tool_name = str(action_obj.get("tool_name", "")).strip()
        arguments = action_obj.get("arguments", {})
        if not tool_name or not isinstance(arguments, dict):
            base_updates["pending_action"] = {"action": "retry_decide"}
            base_updates["retry_count"] = state["retry_count"] + 1
            base_updates.update(_append_error_code(state, "AGT_DECIDE_002"))
            decision_trace.append(
                {
                    "round": next_round,
                    "action": "retry",
                    "error_code": "AGT_DECIDE_002",
                    "raw_output": raw_output[:400],
                }
            )
            base_updates["decision_trace"] = decision_trace
            if base_updates["retry_count"] >= state["max_retries"]:
                base_updates["pending_action"] = {"action": "fallback"}
            return base_updates
        if state.get("tool_calls", 0) >= state.get("tool_budget", 0):
            return _build_forced_final_updates(
                state=state,
                error_code="AGT_BUDGET_001",
                reason="tool_budget_exhausted_request_final",
                decision_trace=decision_trace,
                round_no=next_round,
            )
        if state.get("round", 0) >= state.get("max_rounds", 0):
            return _build_forced_final_updates(
                state=state,
                error_code="AGT_BUDGET_002",
                reason="max_rounds_reached_request_final",
                decision_trace=decision_trace,
                round_no=next_round,
            )
        base_updates["pending_action"] = {
            "action": "tool",
            "tool_name": tool_name,
            "arguments": arguments,
            "reason": str(action_obj.get("reason", "")),
        }
        decision_trace.append(
            {
                "round": next_round,
                "action": "tool",
                "tool_name": tool_name,
                "reason": str(action_obj.get("reason", ""))[:300],
            }
        )
        base_updates["decision_trace"] = decision_trace
        return base_updates
    
    seed_quality = state.get("bootstrap_context", {}).get("seed_quality", {})
    first_round = next_round <= 1
    seed_low = isinstance(seed_quality, dict) and not bool(seed_quality.get("has_auth_neighbor", False))
    guard_state = str(state.get("guard_evidence_state", "unknown"))
    if action == "final" and first_round and seed_low and guard_state != "present" and state.get("auth_lookup_enabled", True):
        base_updates["pending_action"] = {
            "action": "tool",
            "tool_name": "auth_lookup",
            "arguments": {"entry_symbol": state.get("entry_symbol", ""), "limit": 6},
            "reason": "seed_low_force_auth_evidence",
        }
        decision_trace.append(
            {
                "round": next_round,
                "action": "tool_forced_auth_lookup",
                "reason": "seed_low_first_round_no_direct_final",
            }
        )
        base_updates["decision_trace"] = decision_trace
        return base_updates

    missing_fact_types = [str(x) for x in state.get("missing_fact_types", []) if str(x).strip()]
    missing_fact_strategy = state.get("missing_fact_strategy", {}) if isinstance(state.get("missing_fact_strategy", {}), dict) else {}
    missing_terms = [str(x) for x in missing_fact_strategy.get("strategy_terms", []) if str(x).strip()]
    if (
        action == "final"
        and missing_fact_types
        and int(state.get("tool_calls", 0)) <= 1
        and int(state.get("retrieval_coverage", {}).get("rag_hit_count", 0)) < 4
    ):
        forced_terms = missing_terms[:18] if missing_terms else _rag_query_terms_from_state(state)[:12]
        base_updates["pending_action"] = {
            "action": "tool",
            "tool_name": "rag_auth_query",
            "arguments": {
                "entry_symbol": state.get("entry_symbol", ""),
                "limit": 12,
                "hops": 2,
                "top_k": 32,
                "query_terms": forced_terms,
                "query_text": " ".join(forced_terms),
                "exclude_path_ids": [str(x) for x in state.get("retrieval_coverage", {}).get("path_ids", [])[:20]],
                "unified_index_path": str(state.get("unified_index_path", "")),
            },
            "reason": "missing_fact_types_force_retrieval",
        }
        decision_trace.append(
            {
                "round": next_round,
                "action": "tool_forced_missing_fact_retrieval",
                "missing_fact_types": missing_fact_types[:6],
            }
        )
        base_updates["decision_trace"] = decision_trace
        return base_updates

    final_payload = {
        "verdict": str(action_obj.get("verdict", "")),
        "risk_level": str(action_obj.get("risk_level", "")),
        "auth_evidence": action_obj.get("auth_evidence", []),
        "missing_checks": action_obj.get("missing_checks", []),
        "poc_payload": str(action_obj.get("poc_payload", "")),
        "rationale": str(action_obj.get("rationale", "")),
    }
    rule_decision = state.get("rule_decision", {})
    relation_facts = state.get("relation_facts", {})
    rule_verdict = str(rule_decision.get("verdict", "")).strip().lower() if isinstance(rule_decision, dict) else ""
    scorecard = rule_decision.get("scorecard", {}) if isinstance(rule_decision.get("scorecard", {}), dict) else {}
    hard_guard_ok = (
        bool(scorecard.get("high_conf_guard_hit", False))
        and int(scorecard.get("path_evidence_count", 0)) >= 2
        and float(scorecard.get("avg_hit_score", 0.0)) >= 0.55
        and str((relation_facts if isinstance(relation_facts, dict) else {}).get("guard_dominates_sink", "")).strip().lower() == "true"
        and not bool((relation_facts if isinstance(relation_facts, dict) else {}).get("pre_auth_allow_on_untrusted_input", False))
    )
    if (
        str(final_payload.get("verdict", "")).strip().lower() == "vuln"
        and rule_verdict == "non-vuln"
        and hard_guard_ok
        and not _has_explicit_bypass_evidence(
            relation_facts if isinstance(relation_facts, dict) else {},
            proposed_payload=final_payload,
        )
    ):
        final_payload = {
            "verdict": "non-vuln",
            "risk_level": str(rule_decision.get("risk_level", "low")) if isinstance(rule_decision, dict) else "low",
            "auth_evidence": [str(x) for x in (rule_decision.get("auth_evidence", []) if isinstance(rule_decision, dict) else [])][:8],
            "missing_checks": [str(x) for x in (rule_decision.get("missing_checks", []) if isinstance(rule_decision, dict) else [])][:8],
            "poc_payload": str(rule_decision.get("poc_payload", "")) if isinstance(rule_decision, dict) else "",
            "rationale": "硬约束生效：规则层判定非漏洞且未发现可验证 bypass 证据链，禁止输出漏洞结论。",
        }
        decision_trace.append(
            {
                "round": next_round,
                "action": "final_overridden_by_rule_guard",
                "reason": "rule_nonvuln_without_bypass_chain",
            }
        )
    base_updates["pending_action"] = {"action": "critic"}
    base_updates["pending_verdict"] = final_payload
    decision_trace.append(
        {
            "round": next_round,
            "action": "final_proposed",
            "verdict": str(action_obj.get("verdict", "")),
            "risk_level": str(action_obj.get("risk_level", "")),
        }
    )
    base_updates["decision_trace"] = decision_trace
    return base_updates


def tool_execute_node(state: AgentState) -> Dict[str, Any]:
    action = state.get("pending_action", {})
    tool_name = str(action.get("tool_name", "")).strip()
    arguments = action.get("arguments", {})
    if tool_name == "rag_auth_query":
        raw_args = arguments if isinstance(arguments, dict) else {}
        enriched_args = dict(raw_args)
        enriched_args["entry_symbol"] = str(enriched_args.get("entry_symbol", "")).strip() or str(state.get("entry_symbol", ""))
        try:
            limit_val = int(enriched_args.get("limit", 20))
        except Exception:
            limit_val = 20
        try:
            top_k_val = int(enriched_args.get("top_k", 20))
        except Exception:
            top_k_val = 20
        enriched_args["limit"] = max(1, min(20, limit_val))
        enriched_args["top_k"] = max(1, min(40, top_k_val))
        auto_terms = _rag_query_terms_from_state(state)
        existing_terms = [str(x).strip() for x in enriched_args.get("query_terms", [])] if isinstance(enriched_args.get("query_terms", []), list) else []
        merged_terms = list(dict.fromkeys([x for x in existing_terms + auto_terms if x]))
        enriched_args["query_terms"] = merged_terms[:20]
        if not str(enriched_args.get("query_text", "")).strip():
            enriched_args["query_text"] = " ".join(merged_terms[:16])
        if not isinstance(enriched_args.get("exclude_path_ids", []), list):
            enriched_args["exclude_path_ids"] = []
        if not enriched_args.get("exclude_path_ids"):
            enriched_args["exclude_path_ids"] = [str(x) for x in state.get("retrieval_coverage", {}).get("path_ids", [])[:20]]
        arguments = enriched_args
    elif tool_name == "auth_lookup":
        raw_args = arguments if isinstance(arguments, dict) else {}
        enriched_args = dict(raw_args)
        enriched_args["entry_symbol"] = str(enriched_args.get("entry_symbol", "")).strip() or str(state.get("entry_symbol", ""))
        try:
            limit_val = int(enriched_args.get("limit", 6))
        except Exception:
            limit_val = 6
        enriched_args["limit"] = max(2, min(12, limit_val))
        if not isinstance(enriched_args.get("exclude_path_ids", []), list):
            enriched_args["exclude_path_ids"] = []
        if not enriched_args.get("exclude_path_ids"):
            enriched_args["exclude_path_ids"] = [str(x) for x in state.get("retrieval_coverage", {}).get("path_ids", [])[:20]]
        if not isinstance(enriched_args.get("exclude_symbol_ids", []), list):
            enriched_args["exclude_symbol_ids"] = []
        if not enriched_args.get("exclude_symbol_ids"):
            enriched_args["exclude_symbol_ids"] = [
                str(x.get("symbol_id", ""))
                for x in state.get("evidence_snippets", [])
                if isinstance(x, dict) and str(x.get("symbol_id", "")).strip()
            ][:20]
        arguments = enriched_args
    history = list(state.get("tool_history", []))
    if tool_name == "auth_lookup" and not state.get("auth_lookup_enabled", True):
        history.append(
            {
                "round": state.get("round", 0),
                "tool_name": tool_name,
                "arguments": arguments,
                "status": "error",
                "error_code": "AGT_TOOL_001",
                "error": "auth_lookup disabled",
                "summary": {},
            }
        )
        updates: Dict[str, Any] = {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_error_count": state.get("tool_error_count", 0) + 1,
            "tool_history": history,
            "error_trace": "auth_lookup disabled",
            "pending_action": {},
        }
        updates.update(_append_error_code(state, "AGT_TOOL_001"))
        return updates
    try:
        result = state["tool_registry"].call(tool_name, arguments, timeout_ms=state["tool_timeout_ms"])
        result_data = _tool_payload_data(result)
        summary = _summarize_tool_result(tool_name, result)
        compact_payload = _compact_tool_payload_for_reflection(tool_name, result)
        candidate_evidence = _extract_evidence_snippets(tool_name, result, max_items=3)
        reflection = _reflect_tool_result(
            state=state,
            tool_name=tool_name,
            arguments=arguments,
            summary=summary,
            compact_payload=compact_payload,
            candidate_evidence=candidate_evidence,
        )
        selected_evidence: List[Dict[str, Any]] = []
        if candidate_evidence:
            id_map = {f"E{idx}": item for idx, item in enumerate(candidate_evidence[:4], start=1)}
            for eid in reflection.get("selected_evidence_ids", []):
                if eid in id_map:
                    selected_evidence.append(id_map[eid])
        if not selected_evidence and candidate_evidence and reflection.get("risk_signal") in {"high", "medium"}:
            selected_evidence = candidate_evidence[:1]
        evidence_snippets = _merge_evidence(list(state.get("evidence_snippets", [])), selected_evidence, max_items=4)
        analysis_notes = list(state.get("analysis_notes", []))
        analysis_notes.append(
            {
                "round": state.get("round", 0),
                "tool_name": tool_name,
                "assessment": reflection.get("assessment", ""),
                "risk_signal": reflection.get("risk_signal", "unknown"),
                "need_more_context": bool(reflection.get("need_more_context", True)),
                "next_focus_symbols": reflection.get("next_focus_symbols", []),
                "semantic_impact": reflection.get("semantic_impact", "unknown"),
            }
        )
        retrieval_coverage = dict(state.get("retrieval_coverage", {}))
        retrieval_coverage = _merge_retrieval_coverage(
            retrieval_coverage,
            {
                "path_ids": summary.get("path_ids", []),
                "path_evidence_count": int(summary.get("path_evidence_count", 0)),
            },
        )
        if tool_name == "rag_auth_query":
            retrieval_coverage = _merge_retrieval_coverage(
                retrieval_coverage,
                {
                    "rag_hit_count": int(summary.get("rag_hit_count", 0)),
                    "adopted_hits": int(summary.get("adopted_hits", 0)),
                    "matched_features": summary.get("matched_features", []),
                    "avg_hit_score": float(summary.get("avg_hit_score", 0.0)),
                    "high_conf_hit_count": int(summary.get("high_conf_hit_count", 0)),
                    "chunk_type_hits": summary.get("chunk_type_hits", {}),
                    "high_conf_guard_hit": bool(summary.get("coverage_delta", {}).get("high_conf_guard_hit", False))
                    if isinstance(summary.get("coverage_delta", {}), dict)
                    else False,
                    "coverage_delta": summary.get("coverage_delta", {}),
                    "has_auth_neighbor": bool(summary.get("adopted_hits", 0)),
                    "authz_impl_seen": bool(summary.get("coverage_delta", {}).get("authz_impl_seen", False))
                    if isinstance(summary.get("coverage_delta", {}), dict)
                    else False,
                    "has_sensitive_neighbor": bool(summary.get("coverage_delta", {}).get("has_sensitive_neighbor", False))
                    if isinstance(summary.get("coverage_delta", {}), dict)
                    else False,
                },
            )
        evidence_graph = _merge_evidence_graph(
            state.get("evidence_graph", {}),
            _build_evidence_graph_from_result(tool_name, result),
        )
        coverage_from_graph = evidence_graph.get("coverage", {})
        if isinstance(coverage_from_graph, dict):
            retrieval_coverage = _merge_retrieval_coverage(retrieval_coverage, coverage_from_graph)
        decision_context = dict(state.get("decision_context", {})) if isinstance(state.get("decision_context", {}), dict) else {}
        decision_context.update(
            {
                "latest_tool": tool_name,
                "latest_assessment": reflection.get("assessment", ""),
                "latest_risk_signal": reflection.get("risk_signal", "unknown"),
                "need_more_evidence": bool(reflection.get("need_more_context", True)),
                "path_ids": [str(x) for x in retrieval_coverage.get("path_ids", [])],
            }
        )
        history.append(
            {
                "round": state.get("round", 0),
                "tool_name": tool_name,
                "arguments": arguments,
                "status": "ok",
                "tool_result_code": str(result.get("code", "AGT_TOOL_OK")),
                "tool_result_message": str(result.get("message", "ok")),
                "duration_ms": int(result.get("duration_ms", 0)),
                "summary": summary,
                "reflection": {
                    "risk_signal": reflection.get("risk_signal", "unknown"),
                    "semantic_impact": reflection.get("semantic_impact", "unknown"),
                    "need_more_context": bool(reflection.get("need_more_context", True)),
                },
                "raw_data_keys": sorted([str(x) for x in result_data.keys()])[:12],
            }
        )
        return {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_error_count": 0,
            "tool_history": history,
            "analysis_notes": analysis_notes[-8:],
            "evidence_snippets": evidence_snippets,
            "retrieval_coverage": retrieval_coverage,
            "evidence_graph": evidence_graph,
            "decision_context": decision_context,
            "code_context_docs": _merge_docs(
                state.get("code_context_docs", []),
                _render_evidence_docs(evidence_snippets),
                limit=24,
            ),
            "pending_action": {},
            "error_trace": "",
        }
    except ToolError as exc:
        history.append(
            {
                "round": state.get("round", 0),
                "tool_name": tool_name,
                "arguments": arguments,
                "status": "error",
                "error_code": exc.code,
                "error": exc.message,
                "detail": exc.detail,
                "summary": {},
            }
        )
        updates: Dict[str, Any] = {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_error_count": state.get("tool_error_count", 0) + 1,
            "tool_history": history,
            "error_trace": exc.message,
            "pending_action": {},
        }
        updates.update(_append_error_code(state, exc.code))
        return updates
    except Exception as exc:
        history.append(
            {
                "round": state.get("round", 0),
                "tool_name": tool_name,
                "arguments": arguments,
                "status": "error",
                "error_code": "AGT_TOOL_004",
                "error": str(exc),
                "summary": {},
            }
        )
        updates: Dict[str, Any] = {
            "tool_calls": state.get("tool_calls", 0) + 1,
            "tool_error_count": state.get("tool_error_count", 0) + 1,
            "tool_history": history,
            "error_trace": str(exc),
            "pending_action": {},
        }
        updates.update(_append_error_code(state, "AGT_TOOL_004"))
        return updates


def critic_node(state: AgentState) -> Dict[str, Any]:
    proposed_raw = state.get("pending_verdict", {})
    proposed = proposed_raw if isinstance(proposed_raw, dict) else {}
    verdict_raw = proposed.get("verdict", "")
    risk_level_raw = proposed.get("risk_level", "")
    rationale_raw = proposed.get("rationale", "")
    conflicts: List[str] = []
    if not isinstance(proposed_raw, dict):
        conflicts.append("json_unparseable_or_not_object")
    if not isinstance(verdict_raw, str):
        conflicts.append("verdict_type_invalid")
    if not isinstance(risk_level_raw, str):
        conflicts.append("risk_level_type_invalid")
    if not isinstance(rationale_raw, str):
        conflicts.append("rationale_type_invalid")
    verdict = str(verdict_raw).strip().lower() if isinstance(verdict_raw, str) else ""
    risk_level = str(risk_level_raw).strip().lower() if isinstance(risk_level_raw, str) else ""
    rationale = str(rationale_raw).strip() if isinstance(rationale_raw, str) else ""
    if not verdict:
        conflicts.append("verdict_empty")
    if verdict and verdict not in {"vuln", "non-vuln", "need_more_evidence"}:
        conflicts.append("verdict_enum_invalid")
    if not risk_level:
        conflicts.append("risk_level_empty")
    if risk_level and risk_level not in {"low", "medium", "high"}:
        conflicts.append("risk_level_enum_invalid")
    if not rationale:
        conflicts.append("rationale_empty")
    relation_facts = state.get("relation_facts", {}) if isinstance(state.get("relation_facts", {}), dict) else {}
    rule_decision = state.get("rule_decision", {}) if isinstance(state.get("rule_decision", {}), dict) else {}
    rule_verdict = str(rule_decision.get("verdict", "")).strip().lower()
    bypass_evidence = _has_explicit_bypass_evidence(relation_facts, proposed_payload=proposed)
    guard_dominates = str(relation_facts.get("guard_dominates_sink", "")).strip().lower() == "true"
    guard_present = bool(relation_facts.get("guard_present", False))
    semantic_reject = bool(verdict == "vuln" and rule_verdict == "non-vuln" and not bypass_evidence)
    semantic_reason = "规则层非漏洞且无bypass证据链，建议驳回漏洞结论" if semantic_reject else ""
    lite_review_flags = {
        "schema_ok": len(conflicts) == 0,
        "needs_escalation": len(conflicts) > 0 or semantic_reject,
        "hard_conflicts": conflicts,
        "semantic_reject": semantic_reject,
        "semantic_reason": semantic_reason,
        "bypass_evidence": bypass_evidence,
        "guard_dominates_sink": str(relation_facts.get("guard_dominates_sink", "")),
    }
    critic_history = list(state.get("critic_history", []))
    critic_history.append(
        {
            "round": state.get("round", 0),
            "mode": "critic_lite",
            "decision": "REJECT" if semantic_reject else "APPROVE",
            "critique": semantic_reason or ("schema conflict" if conflicts else "schema/semantic check passed"),
            "schema_ok": bool(lite_review_flags.get("schema_ok", False)),
            "needs_escalation": bool(lite_review_flags.get("needs_escalation", False)),
            "hard_conflicts": [str(x) for x in conflicts],
        }
    )
    decision_trace = list(state.get("decision_trace", []))
    decision_trace.append(
        {
            "round": state.get("round", 0),
            "action": "critic_lite_checked",
            "schema_ok": bool(lite_review_flags.get("schema_ok", False)),
            "needs_escalation": bool(lite_review_flags.get("needs_escalation", False)),
            "hard_conflicts": [str(x) for x in conflicts],
            "semantic_reject": semantic_reject,
            "semantic_reason": semantic_reason,
        }
    )
    fallback_action = {
        "action": "final",
        "verdict": proposed.get("verdict", state.get("verdict", "non-vuln")),
        "risk_level": proposed.get("risk_level", state.get("risk_level", "low")),
        "auth_evidence": proposed.get("auth_evidence", state.get("auth_evidence", [])),
        "missing_checks": proposed.get("missing_checks", state.get("missing_checks", [])),
        "poc_payload": proposed.get("poc_payload", state.get("poc_payload", "")),
        "rationale": proposed.get("rationale", state.get("rationale", "")),
    }
    return {
        "pending_action": fallback_action,
        "critic_history": critic_history,
        "lite_review_flags": lite_review_flags,
        "decision_trace": decision_trace,
    }


def budget_guard_node(state: AgentState) -> Dict[str, Any]:
    error_codes = [str(x) for x in state.get("error_codes", [])]
    bootstrap_unavailable = _has_bootstrap_evidence_unavailable(error_codes)
    bootstrap_grace_used = bool(state.get("bootstrap_grace_used", False))
    if state.get("tool_error_count", 0) >= 2:
        if state.get("retry_count", 0) < state.get("max_retries", 0):
            return {
                "pending_action": {"action": "agent_decide"},
                "retry_count": state.get("retry_count", 0) + 1,
            }
        return {"pending_action": {"action": "fallback"}}
    if state.get("tool_calls", 0) >= state.get("tool_budget", 0):
        updates = {"pending_action": {"action": "agent_decide"}}
        if bootstrap_unavailable and not bootstrap_grace_used:
            updates["bootstrap_grace_used"] = True
        updates.update(_append_error_code(state, "AGT_BUDGET_001"))
        return updates
    if state.get("round", 0) >= state.get("max_rounds", 0):
        updates = {"pending_action": {"action": "agent_decide"}}
        if bootstrap_unavailable and not bootstrap_grace_used:
            updates["bootstrap_grace_used"] = True
        updates.update(_append_error_code(state, "AGT_BUDGET_002"))
        return updates
    return {"pending_action": {"action": "agent_decide"}}


def action_route(state: AgentState) -> str:
    action = str(state.get("pending_action", {}).get("action", "")).strip().lower()
    if action in {"retry_decide", "agent_decide"}:
        return "agent_decide"
    if action == "budget_guard":
        return "budget_guard"
    if action == "semantic_prepare_delta":
        return "semantic_prepare_delta"
    if action == "critic":
        return "critic"
    if action == "tool":
        if state.get("tool_calls", 0) >= state.get("tool_budget", 0):
            return "fallback_mode"
        if state.get("round", 0) > state.get("max_rounds", 0):
            return "fallback_mode"
        return "tool_execute"
    if action in {"final", "finalize"}:
        return "finalize"
    return "fallback_mode"


def semantic_refresh_route(state: AgentState) -> str:
    action = str(state.get("pending_action", {}).get("action", "")).strip().lower()
    if action == "semantic_prepare_delta":
        return "semantic_prepare_delta"
    return "budget_guard"


def finalize_node(state: AgentState) -> Dict[str, Any]:
    action = state.get("pending_action", {})
    verdict = str(action.get("verdict", "")).strip().lower()
    risk_level = str(action.get("risk_level", "")).strip().lower()
    rationale = str(action.get("rationale", "")).strip()
    updates: Dict[str, Any] = {}
    if not verdict or not risk_level or not rationale:
        updates.update(_append_error_code(state, "AGT_FINAL_001"))
        verdict = verdict or "non-vuln"
        risk_level = risk_level or "low"
        rationale = rationale or "final 结果字段缺失，已降级处理。"
    if verdict not in {"vuln", "non-vuln", "need_more_evidence"}:
        updates.update(_append_error_code(state, "AGT_FINAL_002"))
        verdict = "non-vuln"
    if risk_level not in {"low", "medium", "high"}:
        risk_level = "medium"
    decision_trace = list(state.get("decision_trace", []))
    decision_trace.append({"round": state.get("round", 0), "action": "final", "verdict": verdict, "risk_level": risk_level})
    updates.update(
        {
            "verdict": verdict,
            "risk_level": risk_level,
            "auth_evidence": [str(x) for x in action.get("auth_evidence", [])][:8],
            "missing_checks": [str(x) for x in action.get("missing_checks", [])][:8],
            "poc_payload": str(action.get("poc_payload", ""))[:600],
            "rationale": rationale[:1000],
            "pending_action": {},
            "error_trace": "",
            "decision_trace": decision_trace,
        }
    )
    return updates


def fallback_mode_node(state: AgentState) -> Dict[str, Any]:
    rule_decision = state.get("rule_decision", {})
    error_codes = [str(x) for x in state.get("error_codes", [])]
    reason_category = _fallback_reason_category(error_codes)
    rationale_prefix = _fallback_prefix_by_category(reason_category)
    if rule_decision:
        return {
            "verdict": str(rule_decision.get("verdict", "non-vuln")),
            "risk_level": str(rule_decision.get("risk_level", "low")),
            "auth_evidence": [str(x) for x in rule_decision.get("auth_evidence", [])][:8],
            "missing_checks": [str(x) for x in rule_decision.get("missing_checks", [])][:8],
            "poc_payload": str(rule_decision.get("poc_payload", ""))[:600],
            "rationale": f"{rationale_prefix}：{str(rule_decision.get('rationale', ''))}"[:1000],
            "fallback_used": True,
            "pending_action": {},
        }
    merged_code = "\n\n".join([str(s.get("snippet", "")) for s in state["code_snippets"]])
    verdict, auth_evidence, missing_checks, poc_payload = _heuristic_verdict(merged_code)
    risk_level = "high" if verdict == "vuln" else "low"
    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "auth_evidence": auth_evidence,
        "missing_checks": missing_checks,
        "poc_payload": poc_payload,
        "rationale": f"{rationale_prefix}（启发式补偿）。",
        "fallback_used": True,
        "pending_action": {},
    }


def report_node(state: AgentState) -> Dict[str, Any]:
    error_codes = [str(x) for x in state.get("error_codes", [])]
    fallback_reason_category = _fallback_reason_category(error_codes) if state.get("fallback_used", False) else ""
    model_exception_detected = _has_model_exception(error_codes)
    evidence_graph = state.get("evidence_graph", {})
    if not isinstance(evidence_graph, dict):
        evidence_graph = {}
    graph_paths = evidence_graph.get("paths", []) if isinstance(evidence_graph.get("paths", []), list) else []
    graph_path_ids = [str(x.get("path_id", "")) for x in graph_paths if isinstance(x, dict) and str(x.get("path_id", "")).strip()]
    if not graph_path_ids:
        seed = state.get("code_snippets", [])
        seed_item = seed[0] if isinstance(seed, list) and seed else {}
        fallback_path_id = f"bootstrap:{str(state.get('entry_symbol', 'unknown')).strip() or 'unknown'}"
        fallback_path = {
            "path_id": fallback_path_id,
            "evidence": [
                {
                    "file": str(seed_item.get("file", "")) if isinstance(seed_item, dict) else "",
                    "line_range": [],
                    "snippet": _clip_text(str(seed_item.get("snippet", "")) if isinstance(seed_item, dict) else "", 1200),
                    "symbol_id": str(seed_item.get("symbol", state.get("entry_symbol", ""))) if isinstance(seed_item, dict) else str(state.get("entry_symbol", "")),
                }
            ],
        }
        graph_paths = [fallback_path]
        graph_path_ids = [fallback_path_id]
        evidence_graph = {
            **evidence_graph,
            "nodes": evidence_graph.get("nodes", []) if isinstance(evidence_graph.get("nodes", []), list) else [],
            "edges": evidence_graph.get("edges", []) if isinstance(evidence_graph.get("edges", []), list) else [],
            "paths": graph_paths,
            "coverage": {
                **(evidence_graph.get("coverage", {}) if isinstance(evidence_graph.get("coverage", {}), dict) else {}),
                "entry_present": True,
                "path_evidence_count": 1,
                "path_ids": graph_path_ids,
            },
        }
    retrieval_coverage = dict(state.get("retrieval_coverage", {})) if isinstance(state.get("retrieval_coverage", {}), dict) else {}
    retrieval_coverage = _merge_retrieval_coverage(
        retrieval_coverage,
        {"path_ids": graph_path_ids, "path_evidence_count": len(graph_path_ids)},
    )
    decision_context = state.get("decision_context", {})
    if not isinstance(decision_context, dict):
        decision_context = {}
    result: ScanResult = {
        "verdict": state["verdict"] if state["verdict"] in {"vuln", "non-vuln", "need_more_evidence"} else "non-vuln",
        "risk_level": state["risk_level"] if state["risk_level"] in {"low", "medium", "high"} else "medium",
        "auth_evidence": state["auth_evidence"],
        "missing_checks": state["missing_checks"],
        "poc_payload": state["poc_payload"],
        "rationale": state["rationale"],
        "metrics": {
            "llm_calls": state["llm_calls"],
            "prompt_chars": len(state["prompt"]),
            "response_chars": len(state["raw_output"]),
        },
        "raw_output": state["raw_output"],
        "fallback_used": state["fallback_used"],
        "extra": {
            "entry_evidence_bootstrap_enabled": bool(state.get("entry_evidence_bootstrap_enabled", True)),
            "semantic_refresh_enabled": bool(state.get("semantic_refresh_enabled", True)),
            "auth_first_retrieval_enabled": bool(state.get("auth_first_retrieval_enabled", True)),
            "auth_lookup_enabled": bool(state.get("auth_lookup_enabled", True)),
            "unified_index_path": str(state.get("unified_index_path", "")),
            "bootstrap_context": state.get("bootstrap_context", {}),
            "code_context_docs": state.get("code_context_docs", []),
            "auth_context_docs": state.get("auth_context_docs", []),
            "knowledge_context_docs": state.get("knowledge_context_docs", []),
            "knowledge_base_enabled": bool(state.get("knowledge_base_enabled", True)),
            "extracted_context": state["extracted_context"],
            "access_context": state.get("access_context", {}),
            "relation_facts": state.get("relation_facts", {}),
            "gating_decision": state.get("gating_decision", {}),
            "rule_decision": state.get("rule_decision", {}),
            "local_context_aug": state.get("local_context_aug", {}),
            "retrieval_coverage": retrieval_coverage,
            "evidence_graph": evidence_graph,
            "decision_context": decision_context,
            "recon_context": state.get("recon_context", {}),
            "recon_selected_entry": state.get("recon_selected_entry", {}),
            "upstream_context": state.get("upstream_context", {}),
            "handoff_trace": state.get("handoff_trace", []),
            "recon_enabled": bool(state.get("recon_context", {})),
            "upstream_summary": {
                "filter_chain_count": len(state.get("upstream_context", {}).get("filter_chain_candidates", []))
                if isinstance(state.get("upstream_context", {}), dict)
                and isinstance(state.get("upstream_context", {}).get("filter_chain_candidates", []), list)
                else 0,
                "security_config_count": len(state.get("upstream_context", {}).get("security_config_refs", []))
                if isinstance(state.get("upstream_context", {}), dict)
                and isinstance(state.get("upstream_context", {}).get("security_config_refs", []), list)
                else 0,
                "pre_auth_count": len(state.get("upstream_context", {}).get("pre_auth_checks", []))
                if isinstance(state.get("upstream_context", {}), dict)
                and isinstance(state.get("upstream_context", {}).get("pre_auth_checks", []), list)
                else 0,
            },
            "path_evidence_count": int(retrieval_coverage.get("path_evidence_count", len(graph_path_ids))),
            "path_ids": [str(x) for x in retrieval_coverage.get("path_ids", [])],
            "semantic_state": state.get("semantic_state", {}),
            "guard_evidence_state": state.get("guard_evidence_state", "unknown"),
            "semantic_revision": int(state.get("semantic_revision", 0)),
            "semantic_refresh_reason": str(state.get("semantic_refresh_reason", "")),
            "error_trace": state["error_trace"],
            "retry_count": state["retry_count"],
            "tool_history": state.get("tool_history", []),
            "evidence_snippets": state.get("evidence_snippets", []),
            "analysis_notes": state.get("analysis_notes", []),
            "decision_trace": state.get("decision_trace", []),
            "critic_history": state.get("critic_history", []),
            "lite_review_flags": state.get("lite_review_flags", {}),
            "budget_usage": {
                "tool_calls": state.get("tool_calls", 0),
                "tool_budget": state.get("tool_budget", 0),
                "rounds": state.get("round", 0),
                "max_rounds": state.get("max_rounds", 0),
            },
            "error_codes": error_codes,
            "fallback_reason_category": fallback_reason_category,
            "model_exception_detected": model_exception_detected,
        },
    }
    return {"final_result": result}


def init_tooling_state(unified_index_path: str, project_root: str) -> Dict[str, Any]:
    index = Path(unified_index_path).expanduser().resolve()
    root = Path(project_root).expanduser().resolve()
    if not index.exists():
        return {"tool_registry": ToolRegistry(), "tools_schema": []}
    registry = build_default_tool_registry(unified_index_path=index, project_root=root)
    return {"tool_registry": registry, "tools_schema": registry.list_tools()}
