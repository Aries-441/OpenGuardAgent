import json
import sys
import os
from pathlib import Path

sys.path.insert(0, os.getcwd())
from openguard.agents.recon_agent import ReconAgent
from openguard.infra.resolver import load_resolver
from openguard.agents.recon_agent import _record_features, _build_guard_coverage, _build_call_graph, _compute_upstream_boosts, _candidate_from_record

def get_candidates(index_path, merge=False):
    resolver = load_resolver(unified_index_path=index_path)
    symbol_defs = list(getattr(resolver.store, "symbols", []))
    dedup_records = {}
    
    for d in symbol_defs:
        rec = d if isinstance(d, dict) else d.__dict__
        sid = str(rec.get("symbol_id", ""))
        if not sid: continue
        
        file_path = str(rec.get("file", "")).lower()
        if "\\src\\test\\" in file_path or "/src/test/" in file_path or "\\src\\it\\" in file_path or "/src/it/" in file_path:
            continue
            
        prev = dedup_records.get(sid)
        if prev is None or float(rec.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
            dedup_records[sid] = rec

    prepared = [_record_features(rec) for rec in dedup_records.values()]
    guard_coverage = _build_guard_coverage(prepared)
    forward_graph, reverse_graph = _build_call_graph(resolver=resolver, top_k=5)
    upstream_boosts = _compute_upstream_boosts(prepared=prepared, forward_graph=forward_graph, reverse_graph=reverse_graph)
    
    candidates = []
    for features, rec in zip(prepared, dedup_records.values()):
        boost = float(upstream_boosts.get(str(features.get("symbol", "")), 0.0))
        c = _candidate_from_record(rec, features=features, guard_coverage=guard_coverage, upstream_boost=boost)
        if float(c.get("risk_score", 0.0)) > 0.3:
            candidates.append(c)
            
    candidates = sorted(candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
    
    if merge:
        candidate_symbols = {c['symbol'] for c in candidates}
        redundant_callees = set()
        for caller in candidate_symbols:
            callees = forward_graph.get(caller, set())
            for callee in callees:
                if callee in candidate_symbols and callee != caller:
                    redundant_callees.add(callee)
            for hop1 in callees:
                hop2_callees = forward_graph.get(hop1, set())
                for callee in hop2_callees:
                    if callee in candidate_symbols and callee != caller:
                        redundant_callees.add(callee)
        candidates = [c for c in candidates if c['symbol'] not in redundant_callees]
        
    return candidates

def main():
    index_path = Path(r"D:\Desktop\shixi\webgoat_index.json")
    eval_file = Path(r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl")
    
    target_vulns = []
    with open(eval_file, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            sample = json.loads(line)
            if sample.get("label") == "vuln":
                full_sym = sample.get("entry_symbol")
                class_method = full_sym.split(".")[-1] if "." in full_sym.split("#")[0] else full_sym
                target_vulns.append(class_method)
                
    def is_target(candidate_symbol):
        c_class_method = candidate_symbol.split(".")[-1] if "." in candidate_symbol.split("#")[0] else candidate_symbol
        return any(t in c_class_method for t in target_vulns)

    unmerged = get_candidates(index_path, merge=False)
    merged = get_candidates(index_path, merge=True)
    
    print("=== Recall Analysis (Static) ===")
    for N in [10, 20, 50, 100]:
        unmerged_found = len([c for c in unmerged[:N] if is_target(c['symbol'])])
        merged_found = len([c for c in merged[:N] if is_target(c['symbol'])])
        print(f"Top {N:<3} -> Unmerged: {unmerged_found:<2} | Merged: {merged_found:<2}")

if __name__ == "__main__":
    main()