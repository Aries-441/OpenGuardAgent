import json
from pathlib import Path
from typing import Any, Dict, List

from .parsers import JavaProjectParser
from .rag.splitter import split_java_file
from .resolver import load_resolver
from .symbol_store import SymbolStore


def _build_legacy_index_from_jsonl(jsonl_path: Path, output_path: Path) -> Dict[str, Any]:
    symbols: Dict[str, List[Dict[str, str]]] = {}
    with jsonl_path.open("r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            row_id = str(row.get("id", ""))
            for snip in row.get("code_snippets", []):
                file_path = str(snip.get("file", ""))
                symbol = str(snip.get("symbol", ""))
                if symbol:
                    symbols.setdefault(symbol, []).append({"id": row_id, "file": file_path, "symbol": symbol})
    payload = {"source": str(jsonl_path), "symbol_count": len(symbols), "symbols": symbols}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def build_index(
    input_path: Path,
    output_path: Path,
    lang: str = "java",
) -> Dict[str, Any]:
    if input_path.is_file() and input_path.suffix.lower() == ".jsonl":
        raise ValueError("涓嶅啀鏀寔鍩轰簬jsonl鏋勫缓鏃х储寮曪紝璇锋彁渚?--project-root 鏋勫缓 unified-index")
    if lang.lower() != "java":
        raise ValueError(f"鏆備笉鏀寔璇█: {lang}")
    project_root = input_path.resolve()
    parser = JavaProjectParser()
    defs, calls, classes = parser.parse_project(project_root)
    store = SymbolStore(
        symbols=defs,
        callsites=calls,
        classes=classes,
        source_root=str(project_root),
        lang="java",
    )
    chunks_meta: List[Dict[str, Any]] = []
    idx = 0
    for file_path in sorted(project_root.rglob("*.java")):
        rel = str(file_path.resolve().relative_to(project_root)).replace("\\", "/")
        try:
            chunks = split_java_file(file_path)
        except Exception:
            chunks = []
        for c in chunks:
            idx += 1
            cdict = c.to_dict()
            symbol_id = str(cdict.get("name", ""))
            if cdict.get("chunk_type") == "method" and "#" not in symbol_id:
                symbol_id = str(cdict.get("signature", "")) or symbol_id
            chunks_meta.append(
                {
                    "idx": idx,
                    "file_rel": rel,
                    "line_start": int(cdict.get("line_start", 0)),
                    "line_end": int(cdict.get("line_end", 0)),
                    "symbol_id": symbol_id,
                    "fact_types": [],
                    "fact_anchors": [str(x) for x in cdict.get("security_indicators", [])][:12],
                }
            )
    payload = {
        "schema_version": "unified-v2",
        "meta": {
            "source_root": str(project_root),
            "lang": "java",
            "symbol_count": len(defs),
            "callsite_count": len(calls),
            "class_count": len(classes),
            "chunk_meta_count": len(chunks_meta),
        },
        "source_root": str(project_root),
        "lang": "java",
        "symbol_count": len(defs),
        "callsite_count": len(calls),
        "class_count": len(classes),
        "symbols": [x.__dict__ for x in defs],
        "callsites": [x.__dict__ for x in calls],
        "classes": [x.__dict__ for x in classes],
        "chunks_meta": chunks_meta,
        "fact_index": {},
    }
    out = output_path.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def lookup(index_path: Path, query: str, limit: int = 20) -> List[Dict[str, Any]]:
    resolver = load_resolver(index_path.resolve())
    return resolver.lookup_symbol(query, limit=limit)


def trace(index_path: Path, entry_symbol: str, hops: int = 2, top_k: int = 3) -> List[Dict[str, Any]]:
    resolver = load_resolver(index_path.resolve())
    return resolver.trace(entry_symbol=entry_symbol, hops=hops, top_k=top_k)
