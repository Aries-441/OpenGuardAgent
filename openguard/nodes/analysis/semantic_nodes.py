import re
import hashlib
import json
from typing import Dict, Any, List
from openguard.core.state import AgentState

def compact_lower(text: str) -> str:
    return re.sub(r"\s+", "", str(text or "").lower())

def contains_any_token(compact_text: str, tokens: List[str]) -> bool:
    for token in tokens:
        if str(token or "").lower() in compact_text:
            return True
    return False

def collect_context_snippets(state: AgentState) -> List[Dict[str, Any]]:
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
    # ... logic for doc_candidates ...
    dedup: List[Dict[str, Any]] = []
    seen = set()
    for item in merged:
        key = f"{str(item.get('file','')).lower()}|{str(item.get('symbol','')).lower()}|{hashlib.md5(str(item.get('snippet','')).encode('utf-8', errors='ignore')).hexdigest()}"
        if key in seen:
            continue
        seen.add(key)
        dedup.append(item)
    return dedup[:32]

def extract_access_context(state: AgentState) -> Dict[str, Any]:
    # Placeholder for _extract_access_context logic from original nodes.py
    # Ideally this logic should be moved here completely
    return {}

def infer_relation_facts(access_context: Dict[str, Any], snippets: List[Dict[str, Any]]) -> Dict[str, Any]:
    # Placeholder for _infer_relation_facts logic from original nodes.py
    return {}
