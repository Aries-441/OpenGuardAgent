import json
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from openguard.infra.parsers.java_parser import JavaProjectParser
from openguard.infra.parsers.java_splitter import split_java_file
from .resolver import load_resolver
from .symbol_store import SymbolStore


def _file_hash(file_path: Path) -> str:
    sha = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            buf = f.read(65536)
            if not buf:
                break
            sha.update(buf)
    return sha.hexdigest()


def _load_existing_index(output_path: Path) -> Dict[str, Any]:
    if not output_path.exists():
        return {}
    try:
        return json.loads(output_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _extract_terms(text: str) -> List[str]:
    return [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{1,63}", text.lower()) if t]


def build_light_index(project_root: Path, output_path: Path) -> dict:
    """Build a lightweight index for RAG (Retrieval Augmented Generation)."""
    project_root = project_root.resolve()
    output_path = output_path.resolve()
    previous = _load_existing_index(output_path)
    prev_files = previous.get("files", {}) if isinstance(previous.get("files", {}), dict) else {}
    prev_chunks = previous.get("chunks", []) if isinstance(previous.get("chunks", []), list) else []
    prev_by_file: Dict[str, List[Dict[str, Any]]] = {}
    for chunk in prev_chunks:
        if not isinstance(chunk, dict):
            continue
        file_path = str(chunk.get("file_path", ""))
        if file_path:
            prev_by_file.setdefault(file_path, []).append(chunk)

    all_chunks: List[Dict[str, Any]] = []
    files_hash: Dict[str, str] = {}
    java_files = sorted(project_root.rglob("*.java"))
    for file_path in java_files:
        abs_path = str(file_path.resolve())
        digest = _file_hash(file_path)
        files_hash[abs_path] = digest
        if prev_files.get(abs_path) == digest and abs_path in prev_by_file:
            all_chunks.extend(prev_by_file[abs_path])
            continue
        try:
            chunks = split_java_file(file_path)
            all_chunks.extend([chunk.to_dict() for chunk in chunks])
        except Exception:
            pass

    inverted_terms: Dict[str, List[str]] = {}
    feature_postings: Dict[str, List[str]] = {}
    for chunk in all_chunks:
        chunk_id = str(chunk.get("id", ""))
        if not chunk_id:
            continue
        terms = _extract_terms(str(chunk.get("content", "")))
        for token in set(terms):
            postings = inverted_terms.setdefault(token, [])
            if chunk_id not in postings:
                postings.append(chunk_id)
        features = [str(x) for x in chunk.get("security_indicators", [])]
        for feature in features:
            postings = feature_postings.setdefault(feature, [])
            if chunk_id not in postings:
                postings.append(chunk_id)

    payload = {
        "chunks": all_chunks,
        "inverted_terms": inverted_terms,
        "feature_postings": feature_postings,
        "files": files_hash,
        "meta": {
            "version": "v24-light-1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "project_root": str(project_root),
            "java_file_count": len(java_files),
            "chunk_count": len(all_chunks),
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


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
