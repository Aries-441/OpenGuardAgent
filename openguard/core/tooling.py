from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List

from openguard.infra.code_reader import CodeReader
from openguard.rag.retrieval import query_ue21
from openguard.infra.resolver import load_resolver
from openguard.tools.base import OpenGuardTool, FunctionToolAdapter, ToolContext


@dataclass
class ToolSpec:
    name: str
    description: str
    schema: Dict[str, Any]


class ToolError(Exception):
    def __init__(self, code: str, message: str, retryable: bool, detail: Dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.detail = detail or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "detail": self.detail,
        }


class ToolRegistry:
    def __init__(self, context: ToolContext | None = None) -> None:
        runtime_context = context
        if runtime_context is None:
            cwd = Path.cwd().resolve()
            runtime_context = ToolContext(
                project_root=cwd,
                index_path=cwd,
                resolver=None,
                reader=None,
                rag_index_path=None,
            )
        self._tools: Dict[str, ToolSpec] = {}
        self._tool_impls: Dict[str, OpenGuardTool] = {}
        self._tool_context = runtime_context

    def register(self, spec: ToolSpec, handler: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
        adapter = FunctionToolAdapter(
            name=spec.name,
            description=spec.description,
            args_schema=spec.schema,
            handler=handler,
            context=self._tool_context,
        )
        self.register_tool(adapter)

    def register_tool(self, tool: OpenGuardTool) -> None:
        spec = ToolSpec(name=tool.name, description=tool.description, schema=tool.args_schema)
        self._tools[spec.name] = spec
        self._tool_impls[spec.name] = tool

    def list_tools(self) -> List[Dict[str, Any]]:
        names = sorted(self._tools.keys())
        return [
            {
                "name": self._tools[name].name,
                "description": self._tools[name].description,
                "schema": self._tools[name].schema,
            }
            for name in names
        ]

    def call(self, tool_name: str, arguments: Dict[str, Any], timeout_ms: int = 15000) -> Dict[str, Any]:
        if tool_name not in self._tool_impls:
            raise ToolError(
                code="AGT_TOOL_001",
                message=f"tool not found: {tool_name}",
                retryable=False,
                detail={"tool_name": tool_name},
            )
        try:
            validated = self._validate_arguments(self._tools[tool_name].schema, arguments)
        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(
                code="AGT_TOOL_002",
                message="invalid tool arguments",
                retryable=True,
                detail={"tool_name": tool_name, "arguments": arguments, "reason": str(exc)},
            ) from exc

        timeout_seconds = max(1, int(timeout_ms)) / 1000.0
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(self._tool_impls[tool_name].execute, validated)
                result = future.result(timeout=timeout_seconds)
            if not isinstance(result, dict):
                raise ToolError(
                    code="AGT_TOOL_004",
                    message="tool result must be a dict",
                    retryable=True,
                    detail={"tool_name": tool_name, "result_type": str(type(result))},
                )
            if "data" in result and isinstance(result.get("data"), dict):
                normalized = dict(result)
            else:
                normalized = {
                    "ok": True,
                    "code": "AGT_TOOL_OK",
                    "message": "ok",
                    "data": dict(result),
                    "error": {},
                    "next_actions": [],
                    "duration_ms": int(result.get("duration_ms", 0)) if isinstance(result.get("duration_ms", 0), int) else 0,
                    "tool_name": tool_name,
                    "metadata": {},
                }
            data_payload = normalized.get("data", {})
            if isinstance(data_payload, dict):
                for key, value in data_payload.items():
                    if key not in normalized:
                        normalized[key] = value
            if not bool(normalized.get("ok", True)):
                error_payload = normalized.get("error", {})
                raise ToolError(
                    code=str(normalized.get("code", "AGT_TOOL_004")),
                    message=str(normalized.get("message", f"tool execution failed: {tool_name}")),
                    retryable=True,
                    detail=error_payload if isinstance(error_payload, dict) else {"error": str(error_payload)},
                )
            return normalized
        except FuturesTimeoutError as exc:
            raise ToolError(
                code="AGT_TOOL_003",
                message=f"tool timeout: {tool_name}",
                retryable=True,
                detail={"tool_name": tool_name, "timeout_ms": timeout_ms},
            ) from exc
        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(
                code="AGT_TOOL_004",
                message=f"tool execution failed: {tool_name}",
                retryable=True,
                detail={"tool_name": tool_name, "reason": str(exc)},
            ) from exc

    def _validate_arguments(self, schema: Dict[str, Any], arguments: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ToolError(
                code="AGT_TOOL_002",
                message="tool arguments must be an object",
                retryable=True,
                detail={"arguments_type": str(type(arguments))},
            )
        if schema.get("type") != "object":
            return arguments
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for key in required:
            if key not in arguments:
                raise ToolError(
                    code="AGT_TOOL_002",
                    message=f"missing required argument: {key}",
                    retryable=True,
                    detail={"required": required, "arguments": arguments},
                )
        validated: Dict[str, Any] = dict(arguments)
        for key, value in arguments.items():
            field_schema = properties.get(key, {})
            if not field_schema:
                continue
            self._validate_field_type(key, value, field_schema)
            self._validate_field_range(key, value, field_schema)
        return validated

    def _validate_field_type(self, key: str, value: Any, schema: Dict[str, Any]) -> None:
        field_type = str(schema.get("type", "")).lower()
        ok = True
        if field_type == "string":
            ok = isinstance(value, str)
        elif field_type == "integer":
            ok = isinstance(value, int) and not isinstance(value, bool)
        elif field_type == "number":
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        elif field_type == "boolean":
            ok = isinstance(value, bool)
        elif field_type == "array":
            ok = isinstance(value, list)
        elif field_type == "object":
            ok = isinstance(value, dict)
        if not ok:
            raise ToolError(
                code="AGT_TOOL_002",
                message=f"invalid type for argument: {key}",
                retryable=True,
                detail={"expected": field_type, "actual": str(type(value)), "key": key},
            )

    def _validate_field_range(self, key: str, value: Any, schema: Dict[str, Any]) -> None:
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and isinstance(value, (int, float)) and value < minimum:
            raise ToolError(
                code="AGT_TOOL_002",
                message=f"argument out of range: {key}",
                retryable=True,
                detail={"key": key, "minimum": minimum, "actual": value},
            )
        if maximum is not None and isinstance(value, (int, float)) and value > maximum:
            raise ToolError(
                code="AGT_TOOL_002",
                message=f"argument out of range: {key}",
                retryable=True,
                detail={"key": key, "maximum": maximum, "actual": value},
            )


def build_default_tool_registry(unified_index_path: Path, project_root: Path) -> ToolRegistry:
    resolver = load_resolver(unified_index_path.resolve())
    reader = CodeReader()
    runtime_root = project_root.resolve()
    context = ToolContext(
        project_root=runtime_root,
        index_path=unified_index_path.resolve(),
        resolver=resolver,
        reader=reader,
        rag_index_path=None,
    )
    registry = ToolRegistry(context=context)
    def lookup_symbol_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        query = str(arguments.get("query", "")).strip()
        limit = int(arguments.get("limit", 20))
        extended = resolver.lookup_symbol(query, limit=max(1, limit) + 1)
        matches = extended[:limit]
        return {
            "matches": matches,
            "truncated": len(extended) > len(matches),
        }

    def trace_call_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        entry_symbol = str(arguments.get("entry_symbol", "")).strip()
        requested_hops = int(arguments.get("hops", 2))
        top_k = int(arguments.get("top_k", 3))
        max_hops_limit = 3
        visible_hops = max(1, min(max_hops_limit, requested_hops + 1))
        paths = resolver.trace(entry_symbol=entry_symbol, hops=visible_hops, top_k=top_k)
        filtered_paths = []
        for p in paths:
            filtered_paths.append(p)
        benchmark_entries: List[Dict[str, Any]] = []
        benchmark_hops = sorted(set([h for h in [visible_hops + 1, visible_hops + 2] if h <= 6]))
        benchmark_top_k = max(1, min(2, top_k))
        for hop in benchmark_hops:
            started = time.perf_counter()
            profiled_paths = resolver.trace(entry_symbol=entry_symbol, hops=hop, top_k=benchmark_top_k)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            char_count = len(json.dumps(profiled_paths, ensure_ascii=False))
            benchmark_entries.append(
                {
                    "hops": hop,
                    "top_k": benchmark_top_k,
                    "path_count": len(profiled_paths),
                    "char_count": char_count,
                    "elapsed_ms": elapsed_ms,
                }
            )
        return {
            "paths": filtered_paths,
            "path_count": len(filtered_paths),
            "trace_depth_eval": {
                "requested_hops": requested_hops,
                "visible_hops": visible_hops,
                "benchmark": benchmark_entries,
            },
        }

    def read_symbol_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        symbol_id = str(arguments.get("symbol_id", "")).strip()
        context_lines = int(arguments.get("context_lines", 2))
        max_chars = int(arguments.get("max_chars", 1600))
        candidates = resolver.resolve_entry_symbol(symbol_id, limit=1)
        if not candidates:
            return {"symbol": {}, "snippet": "", "truncated": False}
        symbol = candidates[0]
        file_path = Path(str(symbol.get("file", "")))
        if not file_path.is_absolute():
            file_path = (runtime_root / file_path).resolve()
        snippet = reader.read_file_snippet(
            file_path=file_path,
            start_line=int(symbol.get("start_line", 1)),
            end_line=int(symbol.get("end_line", 1)),
            context_lines=context_lines,
        )
        truncated = False
        if len(snippet) > max_chars:
            snippet = snippet[:max_chars]
            truncated = True
        return {"symbol": symbol, "snippet": snippet, "truncated": truncated}

    def package_context_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        entry_symbol = str(arguments.get("entry_symbol", "")).strip()
        max_hops = int(arguments.get("max_hops", 2))
        top_k = int(arguments.get("top_k", 3))
        blocks = resolver.package_context(
            entry_symbol=entry_symbol,
            project_root=runtime_root,
            max_hops=max_hops,
            top_k=top_k,
        )
        return {"blocks": blocks, "block_count": len(blocks)}

    def read_symbol_batch_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        symbol_ids = arguments.get("symbol_ids", [])
        context_lines = int(arguments.get("context_lines", 2))
        max_chars = int(arguments.get("max_chars", 1600))
        items: List[Dict[str, Any]] = []
        for symbol_id in [str(x).strip() for x in symbol_ids][:12]:
            if not symbol_id:
                continue
            one = read_symbol_handler(
                {
                    "symbol_id": symbol_id,
                    "context_lines": context_lines,
                    "max_chars": max_chars,
                }
            )
            symbol = one.get("symbol", {})
            items.append(
                {
                    "symbol_id": str(symbol.get("symbol_id", symbol_id)) if isinstance(symbol, dict) else symbol_id,
                    "file": str(symbol.get("file", "")) if isinstance(symbol, dict) else "",
                    "snippet": str(one.get("snippet", "")),
                    "truncated": bool(one.get("truncated", False)),
                }
            )
        return {"items": items, "item_count": len(items)}

    def auth_lookup_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        entry_symbol = str(arguments.get("entry_symbol", "")).strip()
        limit = int(arguments.get("limit", 6))
        exclude_path_ids = {str(x).strip() for x in arguments.get("exclude_path_ids", [])} if isinstance(arguments.get("exclude_path_ids", []), list) else set()
        exclude_symbol_ids = {str(x).strip() for x in arguments.get("exclude_symbol_ids", [])} if isinstance(arguments.get("exclude_symbol_ids", []), list) else set()
        traces = resolver.trace(entry_symbol=entry_symbol, hops=2, top_k=max(2, min(5, limit)))
        evidence: List[Dict[str, Any]] = []
        seen = set()
        authn_stems = {"auth", "token", "session", "login", "principal", "credential", "identity"}
        authz_stems = {"permit", "permission", "role", "policy", "acl", "authorize", "deny", "forbid", "guard"}
        object_stems = {"owner", "resource", "account", "tenant", "subject", "object", "userid", "resourceid", "id"}
        sink_stems = {"create", "update", "delete", "remove", "write", "grant", "assign", "reset", "insert", "save", "find"}
        entry_low = entry_symbol.lower()
        entry_method = entry_low.split("#", 1)[-1].split("(", 1)[0] if "#" in entry_low else entry_low
        entry_prefix = entry_low.split("#", 1)[0]
        entry_package = ".".join(entry_prefix.split(".")[:-1]) if "." in entry_prefix else entry_prefix
        for trace_item in traces[: max(2, limit)]:
            for node in trace_item.get("nodes", [])[:5]:
                if not isinstance(node, dict):
                    continue
                symbol_id = str(node.get("symbol_id", "")).strip()
                if not symbol_id or symbol_id in seen:
                    continue
                if symbol_id in exclude_symbol_ids:
                    continue
                seen.add(symbol_id)
                snippet = str(node.get("snippet", ""))
                low = snippet.lower()
                symbol_low = symbol_id.lower()
                terms = set(re.findall(r"[a-z][a-z0-9_]{1,63}", f"{low}\n{symbol_low}"))
                hit_reasons: List[str] = []
                has_authn_signal = sum(1 for s in authn_stems if any(term.startswith(s) for term in terms)) >= 2
                has_authz_signal = sum(1 for s in authz_stems if any(term.startswith(s) for term in terms)) >= 2
                has_object_signal = sum(1 for s in object_stems if any(term.startswith(s) for term in terms)) >= 2
                has_sink_signal = sum(1 for s in sink_stems if any(term.startswith(s) for term in terms)) >= 1
                object_auth_signal = has_authz_signal and has_object_signal
                global_auth_signal = has_authn_signal and not object_auth_signal
                if has_authn_signal or has_authz_signal:
                    hit_reasons.append("auth_signal")
                if symbol_low.startswith(entry_package + ".") and entry_package:
                    hit_reasons.append("scope_nearby")
                if float(node.get("resolution_confidence", 0.0)) >= 0.4:
                    hit_reasons.append("distance_signal")
                if object_auth_signal:
                    hit_reasons.append("object_auth_signal")
                elif global_auth_signal:
                    hit_reasons.append("authn_neighbor")
                if entry_method and entry_method in symbol_low:
                    hit_reasons.append("entry_method_neighbor")
                local_neighbor = ("scope_nearby" in hit_reasons) or ("entry_method_neighbor" in hit_reasons)
                if (object_auth_signal or global_auth_signal) and not local_neighbor:
                    continue
                if not hit_reasons and not has_sink_signal:
                    continue
                line_range = [int(node.get("start_line", 0)), int(node.get("end_line", 0))]
                path_id = f"{str(node.get('file', ''))}:{line_range[0]}-{line_range[1]}:{symbol_id}"
                if path_id in exclude_path_ids:
                    continue
                evidence.append(
                    {
                        "symbol_id": symbol_id,
                        "file": str(node.get("file", "")),
                        "line_range": line_range,
                        "reason": "|".join(hit_reasons[:3]) if hit_reasons else "sink_neighbor",
                        "object_auth_signal": object_auth_signal,
                        "global_auth_signal": global_auth_signal,
                        "snippet": snippet[:1600],
                        "path_id": path_id,
                    }
                )
                if len(evidence) >= max(2, limit):
                    break
            if len(evidence) >= max(2, limit):
                break
        evidence.sort(
            key=lambda x: (
                bool(x.get("object_auth_signal", False)),
                "scope_nearby" in str(x.get("reason", "")),
                "distance_signal" in str(x.get("reason", "")),
            ),
            reverse=True,
        )
        evidence = evidence[: max(2, limit)]
        authz_impl_seen = any(
            bool(item.get("object_auth_signal", False))
            for item in evidence
        )
        has_auth_neighbor = any(
            bool(item.get("object_auth_signal", False)) or bool(item.get("global_auth_signal", False))
            for item in evidence
        )
        has_sensitive_neighbor = any(
            any(term.startswith(stem) for stem in sink_stems for term in re.findall(r"[a-z][a-z0-9_]{1,63}", str(item.get("snippet", "")).lower()))
            for item in evidence
        )
        return {
            "entry_present": bool(entry_symbol),
            "has_auth_neighbor": has_auth_neighbor,
            "has_sensitive_neighbor": has_sensitive_neighbor,
            "authz_impl_seen": authz_impl_seen,
            "evidence": evidence[: max(2, limit)],
        }

    def read_file_chunk_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        file_arg = str(arguments.get("file", "")).strip()
        start_line = int(arguments.get("start_line", 1))
        end_line = int(arguments.get("end_line", start_line))
        context_lines = int(arguments.get("context_lines", 0))
        max_chars = int(arguments.get("max_chars", 2400))
        if not file_arg:
            raise ToolError(
                code="AGT_TOOL_002",
                message="file is required",
                retryable=True,
                detail={"file": file_arg},
            )
        raw_path = Path(file_arg)
        file_path = raw_path if raw_path.is_absolute() else (runtime_root / raw_path).resolve()
        file_path = file_path.resolve()
        root_real = runtime_root.resolve()
        if root_real not in file_path.parents and file_path != root_real:
            raise ToolError(
                code="AGT_TOOL_002",
                message="file path out of project root",
                retryable=False,
                detail={"file": str(file_path), "project_root": str(root_real)},
            )
        if start_line <= 0 or end_line < start_line:
            raise ToolError(
                code="AGT_TOOL_002",
                message="invalid line range",
                retryable=True,
                detail={"start_line": start_line, "end_line": end_line},
            )
        snippet = reader.read_file_snippet(
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            context_lines=context_lines,
        )
        truncated = False
        if len(snippet) > max_chars:
            snippet = snippet[:max_chars]
            truncated = True
        return {
            "file": str(file_path),
            "resolved_real_path": str(file_path),
            "start_line": start_line,
            "end_line": end_line,
            "snippet": snippet,
            "truncated": truncated,
        }

    def rag_auth_query_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        entry_symbol = str(arguments.get("entry_symbol", "")).strip()
        limit = int(arguments.get("limit", 8))
        top_k = int(arguments.get("top_k", limit))
        top_k = max(1, min(40, top_k))
        _ = int(arguments.get("hops", 2))
        query_text = str(arguments.get("query_text", "")).strip()
        query_terms = [str(x).strip() for x in arguments.get("query_terms", []) if str(x).strip()]
        filters = arguments.get("filters", {})
        if not isinstance(filters, dict):
            filters = {}
        merged_query = query_text or " ".join(query_terms).strip()
        if not merged_query:
            merged_query = " ".join([entry_symbol] + query_terms).strip()
        if not filters.get("file_path_contains"):
            entry_class = entry_symbol.split("#", 1)[0].strip()
            if "." in entry_class:
                package_hint = ".".join(entry_class.split(".")[:-1]).replace(".", "/")
                if package_hint:
                    filters["file_path_contains"] = package_hint
        unified_index_path_arg = str(arguments.get("unified_index_path", "")).strip()
        return query_ue21(
            project_root=runtime_root,
            unified_index_path=unified_index_path_arg,
            entry_symbol=entry_symbol,
            top_k=top_k,
            limit=limit,
            query_terms=query_terms,
            query_text=merged_query,
            exclude_path_ids=[str(x) for x in arguments.get("exclude_path_ids", [])] if isinstance(arguments.get("exclude_path_ids", []), list) else [],
        )

    def check_blackboard_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        from openguard.infra.redis import redis_client
        component_name = str(arguments.get("component_name", "")).strip()
        if not component_name:
            return {"status": "error", "message": "component_name is required"}
        
        cached_result = redis_client.hget("ag:blackboard:guard_cache", component_name)
        if cached_result:
            return {"status": "found", "conclusion": json.loads(cached_result)}
        return {"status": "not_found", "message": "Component not yet verified. Please analyze it."}

    def update_blackboard_handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        from openguard.infra.redis import redis_client
        component_name = str(arguments.get("component_name", "")).strip()
        status = str(arguments.get("status", "")).strip()
        reason = str(arguments.get("reason", "")).strip()
        
        if not component_name or not status:
            return {"status": "error", "message": "component_name and status are required"}
            
        payload = {"status": status, "reason": reason, "timestamp": time.time()}
        redis_client.hset("ag:blackboard:guard_cache", component_name, json.dumps(payload))
        return {"status": "success", "message": f"Recorded {status} for {component_name}"}

    class TraceCallTool(OpenGuardTool):
        name = "trace_call"
        description = "追踪调用链路"
        args_schema = {
            "type": "object",
            "properties": {
                "entry_symbol": {"type": "string"},
                "hops": {"type": "integer", "minimum": 1, "maximum": 4},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 5},
            },
            "required": ["entry_symbol"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return trace_call_handler(arguments)

    class ReadSymbolBatchTool(OpenGuardTool):
        name = "read_symbol_batch"
        description = "批量读取多个符号代码片段"
        args_schema = {
            "type": "object",
            "properties": {
                "symbol_ids": {"type": "array"},
                "context_lines": {"type": "integer", "minimum": 0, "maximum": 10},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 4000},
            },
            "required": ["symbol_ids"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return read_symbol_batch_handler(arguments)

    class AuthLookupTool(OpenGuardTool):
        name = "auth_lookup"
        description = "授权优先检索并返回结构化证据"
        args_schema = {
            "type": "object",
            "properties": {
                "entry_symbol": {"type": "string"},
                "limit": {"type": "integer", "minimum": 2, "maximum": 12},
                "exclude_path_ids": {"type": "array"},
                "exclude_symbol_ids": {"type": "array"},
            },
            "required": ["entry_symbol"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return auth_lookup_handler(arguments)

    class RagAuthQueryTool(OpenGuardTool):
        name = "rag_auth_query"
        description = "轻量授权语义检索（metadata-only）"
        args_schema = {
            "type": "object",
            "properties": {
                "entry_symbol": {"type": "string"},
                "query_terms": {"type": "array"},
                "query_text": {"type": "string"},
                "filters": {"type": "object"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 12},
                "hops": {"type": "integer", "minimum": 1, "maximum": 2},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 40},
                "unified_index_path": {"type": "string"},
                "exclude_path_ids": {"type": "array"},
            },
            "required": ["entry_symbol"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return rag_auth_query_handler(arguments)

    class CheckBlackboardTool(OpenGuardTool):
        name = "check_blackboard"
        description = "在分析某个全局安全组件（如拦截器、过滤器）前，查询全局黑板看是否已有其他任务验证过它的安全性。以节省Token。"
        args_schema = {
            "type": "object",
            "properties": {
                "component_name": {"type": "string", "description": "组件的名称或符号ID，例如 'AuthInterceptor'"},
            },
            "required": ["component_name"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return check_blackboard_handler(arguments)

    class UpdateBlackboardTool(OpenGuardTool):
        name = "update_blackboard"
        description = "在分析完一个全局安全组件后，将它的安全性结论写回全局黑板，以便其他任务复用。"
        args_schema = {
            "type": "object",
            "properties": {
                "component_name": {"type": "string", "description": "组件的名称或符号ID"},
                "status": {"type": "string", "enum": ["SAFE", "VULNERABLE", "UNKNOWN"], "description": "组件的安全性结论"},
                "reason": {"type": "string", "description": "得出该结论的简要依据"},
            },
            "required": ["component_name", "status", "reason"],
        }

        def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return update_blackboard_handler(arguments)

    registry.register(
        ToolSpec(
            name="lookup_symbol",
            description="按关键词检索符号",
            schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["query"],
            },
        ),
        lookup_symbol_handler,
    )
    registry.register_tool(TraceCallTool(context=context))
    registry.register(
        ToolSpec(
            name="read_symbol",
            description="读取符号代码片段",
            schema={
                "type": "object",
                "properties": {
                    "symbol_id": {"type": "string"},
                    "context_lines": {"type": "integer", "minimum": 0, "maximum": 10},
                    "max_chars": {"type": "integer", "minimum": 200, "maximum": 4000},
                },
                "required": ["symbol_id"],
            },
        ),
        read_symbol_handler,
    )
    registry.register(
        ToolSpec(
            name="package_context",
            description="打包入口相关上下文",
            schema={
                "type": "object",
                "properties": {
                    "entry_symbol": {"type": "string"},
                    "max_hops": {"type": "integer", "minimum": 1, "maximum": 4},
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 5},
                },
                "required": ["entry_symbol"],
            },
        ),
        package_context_handler,
    )
    registry.register_tool(ReadSymbolBatchTool(context=context))
    registry.register_tool(AuthLookupTool(context=context))
    registry.register_tool(CheckBlackboardTool(context=context))
    registry.register_tool(UpdateBlackboardTool(context=context))
    registry.register(
        ToolSpec(
            name="read_file_chunk",
            description="按行读取文件片段（受项目根目录约束）",
            schema={
                "type": "object",
                "properties": {
                    "file": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                    "context_lines": {"type": "integer", "minimum": 0, "maximum": 20},
                    "max_chars": {"type": "integer", "minimum": 200, "maximum": 6000},
                },
                "required": ["file", "start_line", "end_line"],
            },
        ),
        read_file_chunk_handler,
    )
    registry.register_tool(RagAuthQueryTool(context=context))
    return registry
