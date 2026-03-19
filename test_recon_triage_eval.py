import json
import sys
import os
from pathlib import Path

sys.path.insert(0, os.getcwd())
from openguard.agents.recon_agent import ReconAgent
from openguard.infra.llm_client import build_client
from openguard.infra.config import settings
from rich.console import Console

console = Console()

def run_triage_eval():
    client = build_client(
        provider=settings.provider,
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout_seconds=900,
        max_retries=3,
        retry_backoff_seconds=1.2
    )
    
    agent = ReconAgent(client=client, model=settings.default_model)
    index_path = Path(r"D:\Desktop\shixi\webgoat_index.json")
    eval_file = Path(r"D:\Desktop\shixi\AccessGuard\data\accessguard_eval.jsonl")
    
    # 1. Load the 19 vuln samples from the 10 specific files
    target_vulns = []
    with open(eval_file, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            sample = json.loads(line)
            if sample.get("label") == "vuln":
                # JSONL has partial symbols like 'MissingFunctionACUsers#addUser(User)'
                # Index has full symbols like 'org.owasp.webgoat.lessons.missingac.MissingFunctionACUsers#addUser(User)'
                # We need to extract just the Class#Method part for comparison
                full_sym = sample.get("entry_symbol")
                class_method = full_sym.split(".")[-1] if "." in full_sym.split("#")[0] else full_sym
                target_vulns.append(class_method)
                
    console.print(f"Loaded {len(target_vulns)} target vuln symbols from eval dataset.")
    
    # Try to see what model is being used
    console.print(f"Using model: {settings.default_model}")
    
    # 2. Get Static Candidates (let's get a large batch, e.g., 50)
    console.print("\n[bold cyan]Step 1: Running Static Discovery (Top 50)[/bold cyan]")
    static_candidates = agent._get_static_entry_candidates(index_path, top_n=50)
    
    # Helper to check if a candidate matches a target vuln (using partial match)
    def is_target(candidate_symbol):
        c_class_method = candidate_symbol.split(".")[-1] if "." in candidate_symbol.split("#")[0] else candidate_symbol
        return any(t in c_class_method for t in target_vulns)
    
    static_found = [c for c in static_candidates if is_target(c['symbol'])]
    console.print(f"Static Top 50 Recall: {len(static_found)} / {len(target_vulns)}")
    
    # Mock some global policies that might be found in WebGoat
    mock_global_policies = [
        "The project uses Spring Security.",
        "Most paths are permitAll() or require a basic authenticated session.",
        "There are no strict global Role-based path matchers for /access-control/** or /IDOR/**, meaning local method logic handles it."
    ]
    
    # 3. Run LLM Triage to filter down to Top 20
    console.print("\n[bold cyan]Step 2: Running LLM Batch Triage (Filtering 50 -> 20)[/bold cyan]")
    triaged_candidates_20 = agent._llm_batch_triage(
        candidates=static_candidates,
        global_policies=mock_global_policies,
        target_top_n=20
    )
    
    triaged_found_20 = [c for c in triaged_candidates_20 if is_target(c['symbol'])]
    console.print(f"LLM Triaged Top 20 Recall: {len(triaged_found_20)} / {len(target_vulns)}")
    
    # Output comparison
    console.print("\n[bold green]Comparison[/bold green]")
    console.print(f"Static Top 20 Recall: {len([c for c in static_candidates[:20] if is_target(c['symbol'])])}")
    console.print(f"LLM Triaged Top 20 Recall: {len(triaged_found_20)}")
    
    console.print("\n[bold yellow]Missed Vulns in Triaged Top 20:[/bold yellow]")
    triaged_symbols = [c['symbol'] for c in triaged_candidates_20]
    for v in target_vulns:
        if not any(v in s for s in triaged_symbols):
            # Check if it was at least in the static 50
            in_static = any(v in c['symbol'] for c in static_candidates)
            console.print(f"  - {v} (In static 50: {in_static})")

if __name__ == "__main__":
    run_triage_eval()
