import sys
import os
from pathlib import Path

sys.path.insert(0, os.getcwd())
from openguard.agents.recon_agent import ReconAgent
from openguard.infra.resolver import load_resolver
from openguard.agents.recon_agent import _build_call_graph

def main():
    agent = ReconAgent(client=None, model="test")
    index_path = Path(r"D:\Desktop\shixi\webgoat_index.json")
    
    # 1. Get Top 50
    candidates = agent._get_static_entry_candidates(index_path, top_n=50)
    candidate_symbols = {c['symbol'] for c in candidates}
    
    # 2. Build Call Graph
    resolver = load_resolver(unified_index_path=index_path)
    forward_graph, reverse_graph = _build_call_graph(resolver=resolver, top_k=10)
    
    # 3. Analyze relationships among the Top 50
    print("=== Caller-Callee Relationships within Top 50 ===")
    redundant_callees = set()
    
    for caller in candidate_symbols:
        callees = forward_graph.get(caller, set())
        for callee in callees:
            # We want to find cases where both caller and callee are in the Top 50 list
            # But the callee might not be a direct child, so we can do a simple BFS
            if callee in candidate_symbols:
                print(f"[DIRECT] Caller: {caller}\n         -> Callee: {callee}\n")
                redundant_callees.add(callee)
                
    # Let's also do a 2-hop check
    for caller in candidate_symbols:
        callees = forward_graph.get(caller, set())
        for hop1 in callees:
            hop2_callees = forward_graph.get(hop1, set())
            for callee in hop2_callees:
                if callee in candidate_symbols and callee != caller:
                    print(f"[2-HOP] Caller: {caller}\n        -> {hop1}\n        -> Callee: {callee}\n")
                    redundant_callees.add(callee)
                    
    print(f"Total redundant callees found in Top 50: {len(redundant_callees)}")
    
if __name__ == "__main__":
    main()