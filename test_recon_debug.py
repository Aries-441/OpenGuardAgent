import sys
import os
from pathlib import Path

sys.path.insert(0, os.getcwd())
from openguard.agents.recon_agent import ReconAgent
from openguard.infra.resolver import load_resolver

def main():
    agent = ReconAgent(client=None, model="test")
    index_path = Path(r"D:\Desktop\shixi\webgoat_index.json")
    
    candidates = agent._get_static_entry_candidates(index_path)
    print(f"Total returned by ReconAgent (limited): {len(candidates)}")
    
    print("\nLooking for 'missingac' in paths (Top 20):")
    found = 0
    for c in candidates:
        if 'missingac' in c['file_path'].lower():
            print(f"[{c['risk_score']}] {c['symbol']} -> {c['file_path']}")
            found += 1
            
    if found == 0:
        print("No missingac candidates in the TOP 20 returned by ReconAgent.")
        
    print("\nLet's check the resolver directly for missingac...")
    resolver = load_resolver(unified_index_path=index_path)
    symbol_defs = list(getattr(resolver.store, "symbols", []))
    all_missingac = []
    for d in symbol_defs:
        rec = d if isinstance(d, dict) else d.__dict__
        if 'missingac' in str(rec.get("file", "")).lower():
            all_missingac.append(rec)
            
    print(f"Total symbols found in missingac directory in index: {len(all_missingac)}")

if __name__ == "__main__":
    main()