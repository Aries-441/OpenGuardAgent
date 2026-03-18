import sys
import os
import json
from pathlib import Path

# Add current directory to sys.path to allow imports
sys.path.insert(0, os.getcwd())

try:
    from openguard.core.graph import invoke_scan_graph
    from openguard.infra.llm_client import build_client
    from openguard.infra.config import settings
except ImportError as e:
    print(f"ImportError: {e}")
    print("Please ensure you have installed the package: pip install -e .")
    sys.exit(1)

def run():
    print(f"Provider: {settings.provider}")
    print(f"Model: {settings.default_model}")
    
    client = build_client(
        provider=settings.provider,
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout_seconds=60,
        max_retries=3,
        retry_backoff_seconds=1.0
    )
    
    # Target data
    jsonl_path = Path(r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl")
    sample_id = "webgoat_missingac_addUser_vuln"
    
    # Find sample
    target_row = None
    if not jsonl_path.exists():
         print(f"Error: Data file not found at {jsonl_path}")
         return

    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
                if row.get("id") == sample_id:
                    target_row = row
                    break
            except json.JSONDecodeError:
                continue
    
    if not target_row:
        print(f"Sample {sample_id} not found!")
        return

    entry_symbol = target_row.get("entry_symbol")
    print(f"Entry Symbol: {entry_symbol}")
    
    # Params
    project_root = Path(r"D:\Desktop\shixi\WebGoat")
    unified_index = Path(r"D:\Desktop\shixi\WebGoat\.openguard_unified_index.json")
    
    if not unified_index.exists():
        print(f"Error: Index not found at {unified_index}")
        # Try to build index if missing? No, that takes too long.
        return

    # Invoke
    print("Starting scan...")
    try:
        result = invoke_scan_graph(
            entry_symbol=entry_symbol,
            snippets=[], # FORCE EMPTY as requested
            client=client,
            model=settings.default_model,
            temperature=0.1,
            index_path=unified_index,
            project_root=project_root,
            max_retries=3,
            unified_index_path=str(unified_index),
            entry_evidence_bootstrap_enabled=True,
            tool_budget=40
        )
        
        # Output
        print("-" * 50)
        print(f"Verdict: {result.get('verdict')}")
        print(f"Risk Level: {result.get('risk_level')}")
        print("-" * 50)
        print("Rationale:")
        print(result.get("rationale"))
        print("-" * 50)
        
        # Save full result
        output_file = Path("verification_result.json")
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"Result saved to {output_file.absolute()}")
        
    except Exception as e:
        print(f"Runtime Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    run()
