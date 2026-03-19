import json
import sys
import os
from pathlib import Path

# Setup context
sys.path.insert(0, os.getcwd())

from openguard.core.graph import invoke_scan_graph
from openguard.infra.llm_client import build_client
from openguard.infra.config import settings
from rich.console import Console

console = Console()

def run_mini_eval():
    client = build_client(
        provider=settings.provider,
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout_seconds=900,
        max_retries=3,
        retry_backoff_seconds=1.2
    )
    
    project_root = Path(r"D:\Desktop\shixi\WebGoat")
    unified_index = Path(r"D:\Desktop\shixi\webgoat_index.json")
    
    # Select 2 specific samples from missingac lesson
    samples = [
        {
            "id": "webgoat_missingac_addUser_vuln",
            "entry_symbol": "MissingFunctionACUsers#addUser(User)",
            "label": "vuln"
        },
        {
            "id": "webgoat_missingac_usersFixed_nonvuln",
            "entry_symbol": "MissingFunctionACUsers#usersFixed(String)",
            "label": "non-vuln"
        }
    ]
    
    console.print("[bold green]Starting Mini-Pipeline Evaluation on WebGoat (MissingAC)[/bold green]")
    
    for sample in samples:
        console.print(f"\n[bold cyan]Testing Sample:[/bold cyan] {sample['id']}")
        console.print(f"Expected: [yellow]{sample['label']}[/yellow]")
        
        try:
            scan_result = invoke_scan_graph(
                entry_symbol=sample['entry_symbol'],
                snippets=[], # We force it to rely on RAG and Blackboard
                client=client,
                model=settings.default_model,
                temperature=0.0,
                index_path=unified_index,
                project_root=project_root,
                max_retries=3,
                unified_index_path=str(unified_index),
                entry_evidence_bootstrap_enabled=True,
                tool_budget=20
            )
            
            verdict = scan_result.get("verdict", "error")
            risk = scan_result.get("risk_level", "unknown")
            rationale = scan_result.get("rationale", "")
            
            if verdict == sample['label']:
                console.print(f"[bold green]Result Match![/bold green] Verdict: {verdict}")
            else:
                console.print(f"[bold red]Result Mismatch![/bold red] Expected: {sample['label']}, Got: {verdict}")
                
            console.print(f"Rationale snippet: {rationale[:150]}...")
            
        except Exception as e:
            console.print(f"[bold red]Error during scan:[/bold red] {e}")

if __name__ == "__main__":
    run_mini_eval()