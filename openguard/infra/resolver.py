from collections import defaultdict, deque
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .code_reader import CodeReader
from .symbol_store import ResolvedEdge, SymbolDef, SymbolStore


class SymbolResolver:
    def __init__(self, store: SymbolStore) -> None:
        self.store = store
        self._defs_by_id: Dict[str, SymbolDef] = {x.symbol_id: x for x in store.symbols}
        self._defs_by_method: Dict[str, List[SymbolDef]] = defaultdict(list)
        self._defs_by_class_method_arity: Dict[Tuple[str, str, int], List[SymbolDef]] = defaultdict(list)
        self._class_meta: Dict[str, Dict[str, Any]] = {}
        self._subclasses: Dict[str, List[str]] = defaultdict(list)
        self._reader = CodeReader()
        for c in store.classes:
            key = self._simple_name(c.class_name)
            self._class_meta[key] = {
                "package": c.package,
                "imports": c.imports,
                "super_class": c.super_class,
                "interfaces": c.interfaces,
            }
            if c.super_class:
                self._subclasses[self._simple_name(c.super_class)].append(key)
            for i in c.interfaces:
                self._subclasses[self._simple_name(i)].append(key)
        for d in store.symbols:
            key = d.method_name.lower()
            self._defs_by_method[key].append(d)
            self._defs_by_class_method_arity[(self._simple_name(d.class_name), d.method_name.lower(), len(d.param_types))].append(d)

    def lookup_symbol(self, query: str, limit: int = 20) -> List[Dict[str, Any]]:
        q = query.strip().lower()
        matches: List[SymbolDef] = []
        for d in self.store.symbols:
            if q in d.symbol_id.lower() or q in d.method_name.lower() or q in d.class_name.lower():
                matches.append(d)
        matches.sort(key=lambda x: (x.symbol_id.lower().find(q), x.start_line))
        return [self._def_to_record(x, 1.0, include_snippet=True) for x in matches[:limit]]

    def resolve_entry_symbol(self, entry_symbol: str, limit: int = 5) -> List[Dict[str, Any]]:
        token = entry_symbol.strip()
        if token in self._defs_by_id:
            return [self._def_to_record(self._defs_by_id[token], 1.0, include_snippet=True)]
        fqcn_query = "#" in token and "." in token.split("#", 1)[0]
        if "#" in token:
            class_name, method_sig = token.split("#", 1)
            method_name = method_sig.split("(", 1)[0].strip().lower()
            class_key = self._simple_name(class_name)
            package_prefix = class_name.rsplit(".", 1)[0].strip().lower() if "." in class_name else ""
            candidates = [
                d
                for d in self.store.symbols
                if d.method_name.lower() == method_name and self._simple_name(d.class_name) == class_key
            ]
            if not candidates and package_prefix:
                candidates = [
                    d
                    for d in self.store.symbols
                    if d.method_name.lower() == method_name and d.symbol_id.lower().startswith(package_prefix + ".")
                ]
            if candidates:
                return [self._def_to_record(x, 0.95, include_snippet=True) for x in candidates[:limit]]
            if fqcn_query:
                return []
        method_name = token.split("(")[0].split("#")[-1].strip()
        return self.lookup_symbol(method_name, limit=limit)

    def trace(self, entry_symbol: str, hops: int = 2, top_k: int = 3) -> List[Dict[str, Any]]:
        starts = self.resolve_entry_symbol(entry_symbol, limit=3)
        traces: List[Dict[str, Any]] = []
        for st in starts:
            start_id = st["symbol_id"]
            queue = deque([(start_id, [start_id], 1.0, 0)])
            while queue:
                current, path, score, depth = queue.popleft()
                if depth >= hops:
                    if len(path) > 1:
                        traces.append(self._trace_record(path, score))
                    continue
                edges = self.resolve_callee_candidates(current, top_k=top_k)
                if not edges:
                    if len(path) > 1:
                        traces.append(self._trace_record(path, score))
                    continue
                for edge in edges:
                    if edge.callee_symbol_id in path:
                        continue
                    queue.append(
                        (
                            edge.callee_symbol_id,
                            path + [edge.callee_symbol_id],
                            score * max(0.01, edge.confidence),
                            depth + 1,
                        )
                    )
        traces.sort(key=lambda x: x["resolution_confidence"], reverse=True)
        dedup: List[Dict[str, Any]] = []
        seen = set()
        for t in traces:
            key = "->".join(t["call_path"])
            if key in seen:
                continue
            seen.add(key)
            dedup.append(t)
        return dedup[:20]

    def resolve_callee_candidates(self, caller_symbol_id: str, top_k: int = 3) -> List[ResolvedEdge]:
        caller_def = self._defs_by_id.get(caller_symbol_id)
        if caller_def is None:
            return []
        caller_class = self._simple_name(caller_def.class_name)
        caller_package = caller_def.package
        caller_imports = set(caller_def.imports)
        candidates: List[ResolvedEdge] = []
        for call in self.store.callsites:
            if call.caller_symbol_id != caller_symbol_id:
                continue
            method_candidates = self._defs_by_method.get(call.callee_name.lower(), [])
            scored: List[ResolvedEdge] = []
            for d in method_candidates:
                score, rule = self._score_candidate(
                    caller_class=caller_class,
                    caller_package=caller_package,
                    caller_imports=caller_imports,
                    callsite_receiver=call.receiver_hint,
                    callsite_arity=call.arity,
                    callee=d,
                )
                if score <= 0:
                    continue
                scored.append(
                    ResolvedEdge(
                        caller_symbol_id=caller_symbol_id,
                        callee_symbol_id=d.symbol_id,
                        confidence=round(min(score, 0.99), 3),
                        rule=rule,
                    )
                )
            scored.sort(key=lambda x: x.confidence, reverse=True)
            candidates.extend(scored[:top_k])
        candidates.sort(key=lambda x: x.confidence, reverse=True)
        return candidates[: max(1, top_k)]

    def package_context(self, entry_symbol: str, project_root: Path, max_hops: int = 2, top_k: int = 3) -> List[str]:
        blocks: List[str] = []
        entry_defs = self.resolve_entry_symbol(entry_symbol, limit=3)
        if not entry_defs:
            return []
        seen_symbol_ids = set()
        for info in entry_defs:
            symbol_id = str(info["symbol_id"])
            if symbol_id in seen_symbol_ids:
                continue
            seen_symbol_ids.add(symbol_id)
            blocks.append(self._format_symbol_block(info))
        traces = self.trace(entry_symbol, hops=max_hops, top_k=top_k)
        for t in traces[:10]:
            blocks.append(json.dumps(t, ensure_ascii=False))
            for node in t.get("nodes", [])[1:]:
                d = self._defs_by_id.get(str(node.get("symbol_id", "")))
                if d is None:
                    continue
                if "@PreAuthorize" in "".join(d.annotations) or "Auth" in d.class_name or "Security" in d.class_name:
                    blocks.append(self._format_symbol_block(self._def_to_record(d, 1.0, include_snippet=True)))
        return blocks[:30]

    def _format_symbol_block(self, info: Dict[str, Any]) -> str:
        start_line = int(info.get("start_line", 1))
        end_line = int(info.get("end_line", start_line))
        snippet = str(info.get("snippet", ""))
        return (
            "=== Symbol Definition ===\n"
            f"symbol_id: {info['symbol_id']}\n"
            f"file: {info['file']}:{start_line}-{end_line}\n"
            f"resolution_confidence: {info['resolution_confidence']}\n"
            f"snippet:\n{snippet}\n"
            "========================="
        )

    def _def_to_record(self, d: SymbolDef, confidence: float, include_snippet: bool = False) -> Dict[str, Any]:
        snippet = ""
        if include_snippet:
            snippet = self._reader.read_file_snippet(
                Path(d.file),
                d.start_line,
                min(d.end_line, d.start_line + 80),
                context_lines=2,
            )
        return {
            "symbol_id": d.symbol_id,
            "class_name": d.class_name,
            "method_name": d.method_name,
            "param_types": d.param_types,
            "return_type": d.return_type,
            "file": d.file,
            "start_line": d.start_line,
            "end_line": d.end_line,
            "annotations": d.annotations,
            "snippet": snippet,
            "resolution_confidence": round(confidence, 3),
        }

    def _trace_record(self, path: List[str], score: float) -> Dict[str, Any]:
        nodes: List[Dict[str, Any]] = []
        for sid in path:
            d = self._defs_by_id.get(sid)
            if d is None:
                continue
            nodes.append(self._def_to_record(d, confidence=1.0, include_snippet=True))
        return {
            "call_path": path,
            "resolution_confidence": round(score, 3),
            "nodes": nodes,
        }

    def _score_candidate(
        self,
        caller_class: str,
        caller_package: str,
        caller_imports: set[str],
        callsite_receiver: str,
        callsite_arity: int,
        callee: SymbolDef,
    ) -> Tuple[float, str]:
        score = 0.0
        rule = "weak_global_name"
        callee_class = self._simple_name(callee.class_name)
        if len(callee.param_types) == callsite_arity:
            score += 0.35
            rule = "method_name_plus_arity"
        if callee_class == caller_class:
            score += 0.35
            rule = "same_class_name_plus_arity"
        if caller_package and callee.package and caller_package == callee.package:
            score += 0.15
            rule = "same_package_constraint"
        if callee.package:
            full_class = f"{callee.package}.{callee_class}"
            if full_class in caller_imports or any(i.endswith(f".{callee_class}") for i in caller_imports):
                score += 0.2
                rule = "import_constraint"
        receiver = self._simple_name(callsite_receiver)
        if receiver and receiver == callee_class:
            score += 0.3
            rule = "receiver_hint_constraint"
        if receiver and receiver in self._subclasses and callee_class in self._subclasses[receiver]:
            score += 0.12
            rule = "weak_inheritance_interface"
        if score <= 0:
            score = 0.1
        return score, rule

    def _simple_name(self, text: str) -> str:
        if not text:
            return ""
        normalized = text.strip()
        if "." in normalized:
            return normalized.split(".")[-1]
        return normalized


def load_resolver(unified_index_path: Path) -> SymbolResolver:
    store = SymbolStore.load(unified_index_path)
    return SymbolResolver(store)
