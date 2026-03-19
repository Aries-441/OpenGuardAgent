import json
import sys
import os
from pathlib import Path

# Setup context
sys.path.insert(0, os.getcwd())

from openguard.agents.recon_agent import ReconAgent
from openguard.agents.orchestrator_agent import OrchestratorAgent
from openguard.infra.redis import redis_client
from openguard.core.graph import invoke_scan_graph
from openguard.infra.llm_client import build_client
from openguard.infra.config import settings
from rich.console import Console

console = Console()

def run_e2e_test(target_dir: str):
    console.print(f"[bold green]Starting End-to-End Test for directory:[/bold green] {target_dir}")
    
    project_root = Path(r"D:\Desktop\shixi\WebGoat")
    unified_index = Path(r"D:\Desktop\shixi\webgoat_index.json")
    
    client = build_client(
        provider=settings.provider,
        base_url=settings.base_url,
        api_key=settings.api_key,
        timeout_seconds=900,
        max_retries=3,
        retry_backoff_seconds=1.2
    )

    # ==========================================
    # Phase 1: Recon (Scoped to target_dir)
    # ==========================================
    console.print("\n[bold cyan]=== Phase 1: ReconAgent ===[/bold cyan]")
    recon_agent = ReconAgent(client=None, model="test")
    
    # We need to bypass the [:20] limit in the agent for this specific test
    # so we'll run the internal logic directly here just for E2E testing
    from openguard.infra.resolver import load_resolver
    from openguard.agents.recon_agent import _record_features, _build_guard_coverage, _build_call_graph, _compute_upstream_boosts, _candidate_from_record
    
    resolver = load_resolver(unified_index_path=unified_index)
    symbol_defs = list(getattr(resolver.store, "symbols", []))
    dedup_records = {}
    
    for d in symbol_defs:
        rec = d if isinstance(d, dict) else d.__dict__
        sid = str(rec.get("symbol_id", ""))
        if not sid:
            continue
        # Apply our target_dir filter VERY early to only look at the lesson we want!
        file_path = str(rec.get("file", "")).replace("\\", "/")
        if target_dir.replace("\\", "/") not in file_path:
            continue
            
        prev = dedup_records.get(sid)
        if prev is None or float(rec.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
            dedup_records[sid] = rec

    prepared = [_record_features(rec) for rec in dedup_records.values()]
    guard_coverage = _build_guard_coverage(prepared)
    forward_graph, reverse_graph = _build_call_graph(resolver=resolver, top_k=5)
    upstream_boosts = _compute_upstream_boosts(prepared=prepared, forward_graph=forward_graph, reverse_graph=reverse_graph)
    
    target_candidates = []
    for features, rec in zip(prepared, dedup_records.values()):
        boost = float(upstream_boosts.get(str(features.get("symbol", "")), 0.0))
        c = _candidate_from_record(rec, features=features, guard_coverage=guard_coverage, upstream_boost=boost)
        if float(c.get("risk_score", 0.0)) > 0.3: # Lower threshold for the specific lesson
            target_candidates.append(c)
            
    # Sort them
    target_candidates = sorted(target_candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
    
    console.print(f"Filtered to {len(target_candidates)} high-risk candidates directly in {target_dir}.")
    for c in target_candidates:
        console.print(f"  - [{c['risk_score']:.4f}] {c['symbol']}")

    # Mock ProjectProfileHandoff
    profile = {
        "project_id": "WebGoat_E2E",
        "scan_id": "scan-e2e-123",
        "recon_context": {
            "frameworks": ["Spring Boot", "Spring MVC"],
            "auth_frameworks": ["Spring Security"],
            "global_security_policies": ["Verify JWT token", "Check method level @PreAuthorize"],
            "entry_candidates": target_candidates,
            "risk_files_seed": [],
            "upstream_evidence": [],
            "confidence": 0.9,
            "errors": []
        },
        "suggested_plan": {
            "attention_points": ["Focus on IDOR and BAC vulnerabilities"]
        }
    }

    # ==========================================
    # Phase 2: Orchestrator
    # ==========================================
    console.print("\n[bold cyan]=== Phase 2: OrchestratorAgent ===[/bold cyan]")
    orchestrator = OrchestratorAgent()
    tasks = orchestrator.plan_and_dispatch(profile)
    console.print(f"Dispatched {len(tasks)} tasks to Redis Queue.")

    # ==========================================
    # Phase 3: Analysis Worker (Consuming Queue)
    # ==========================================
    console.print("\n[bold cyan]=== Phase 3: Analysis Worker (Graph) ===[/bold cyan]")
    
    tasks_processed = 0
    while True:
        task_str = redis_client.brpop("ag:queue:analysis_tasks")
        if not task_str:
            break
            
        task = json.loads(task_str)
        entry_symbol = task['selected_entry_symbol']
        console.print(f"\n[bold magenta]Starting Analysis for:[/bold magenta] {entry_symbol}")
        
        try:
            # Here we invoke the REAL analysis graph
            scan_result = invoke_scan_graph(
                entry_symbol=entry_symbol,
                snippets=[], 
                client=client,
                model=settings.default_model,
                temperature=0.0,
                index_path=unified_index,
                project_root=project_root,
                max_retries=3,
                unified_index_path=str(unified_index),
                entry_evidence_bootstrap_enabled=True,
                tool_budget=20,
            )
            
            verdict = scan_result.get("verdict", "error")
            rationale = scan_result.get("rationale", "")
            console.print(f"[bold white]Verdict:[/bold white] {verdict}")
            console.print(f"[bold white]Rationale:[/bold white] {rationale[:200]}...")
            
        except Exception as e:
            console.print(f"[bold red]Analysis failed for {entry_symbol}:[/bold red] {e}")
            
        tasks_processed += 1

    console.print(f"\n[bold green]E2E Test Complete. Processed {tasks_processed} tasks.[/bold green]")

if __name__ == "__main__":
    # Test specifically on the missingac lesson
    run_e2e_test("org/owasp/webgoat/lessons/missingac")