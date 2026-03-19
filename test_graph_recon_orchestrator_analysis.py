import json
from pathlib import Path
from openguard.agents.recon_agent import ReconAgent
from openguard.agents.orchestrator_agent import OrchestratorAgent
from openguard.infra.redis import redis_client

def main():
    print("=== Phase 1: Recon ===")
    recon_agent = ReconAgent(client=None, model="test")
    
    # We use the webgoat index
    index_path = Path(r"D:\Desktop\shixi\webgoat_index.json")
    project_root = Path(r"D:\Desktop\shixi\WebGoat")
    
    # To limit scope for the test, we could theoretically modify the recon agent
    # but let's just let it run its static discovery to get the top candidates.
    print("Running static entry point discovery...")
    candidates = recon_agent._get_static_entry_candidates(index_path)
    print(f"Recon found {len(candidates)} high-risk entry points.")
    
    # Mock a ProjectProfileHandoff from the Recon results
    profile = {
        "project_id": "WebGoat_Test",
        "scan_id": "test-scan-123",
        "recon_context": {
            "frameworks": ["Spring Boot", "Spring MVC"],
            "auth_frameworks": ["Spring Security"],
            "global_security_policies": ["Verify JWT token", "Check method level @PreAuthorize"],
            "entry_candidates": candidates[:5], # Just take the top 5 for the test
            "risk_files_seed": [],
            "upstream_evidence": [],
            "confidence": 0.9,
            "errors": []
        },
        "suggested_plan": {
            "attention_points": ["Focus on IDOR and BAC vulnerabilities"]
        }
    }
    
    print("\n=== Phase 2: Orchestrator ===")
    orchestrator = OrchestratorAgent()
    print("Dispatching tasks...")
    tasks = orchestrator.plan_and_dispatch(profile)
    
    print(f"Dispatched {len(tasks)} tasks.")
    
    print("\n=== Phase 3: Simulated Analysis Worker ===")
    print("Polling Redis Queue for tasks...")
    
    tasks_processed = 0
    while True:
        task_str = redis_client.brpop("ag:queue:analysis_tasks")
        if not task_str:
            break
            
        task = json.loads(task_str)
        print(f"\n[Worker] Received Task for: {task['selected_entry_symbol']}")
        print(f"         Risk Score: {task.get('risk_score', 'N/A')} (Wait, score isn't in handoff directly, it's in DB)")
        print(f"         Global Policies: {task['global_security_policies']}")
        
        # Here is where the AnalysisAgent would run:
        # analysis_agent.run(task)
        tasks_processed += 1
        
    print(f"\n[Worker] Processed {tasks_processed} tasks. Queue is empty.")
    print("=== Integration Flow Complete ===")

if __name__ == "__main__":
    main()
