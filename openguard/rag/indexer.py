from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .splitter import split_java_file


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
        chunks = split_java_file(file_path)
        all_chunks.extend([chunk.to_dict() for chunk in chunks])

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
