from typing import Dict, Any, List

def summarize_tool_result(tool_name: str, result: Dict[str, Any]) -> Dict[str, Any]:
    # Logic from _summarize_tool_result in nodes.py
    if tool_name == "lookup_symbol":
        matches = result.get("matches", [])
        return {"match_count": len(matches)}
    return {"status": "ok"}

def extract_evidence_snippets(tool_name: str, result: Dict[str, Any], max_items: int = 2) -> List[Dict[str, Any]]:
    # Logic from _extract_evidence_snippets in nodes.py
    return []
