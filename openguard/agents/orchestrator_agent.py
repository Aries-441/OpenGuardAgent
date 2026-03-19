import json
from typing import List, Dict, Any
from .base import BaseAgent
from openguard.core.contracts import ProjectProfileHandoff, AnalysisTaskHandoff, UpstreamContext
from openguard.infra.db import db
from openguard.infra.redis import redis_client

class OrchestratorAgent(BaseAgent):
    """
    Orchestrator Agent (The Dispatcher)
    Responsible for receiving the Recon output, generating a scan plan,
    and dispatching individual AnalysisTaskHandoffs to the task queue.
    """
    
    def __init__(self):
        super().__init__(name="orchestrator_agent")
        
    def build_graph(self):
        # Orchestrator uses a direct workflow mapping profile to tasks
        pass
        
    def plan_and_dispatch(self, profile: ProjectProfileHandoff) -> List[AnalysisTaskHandoff]:
        """
        Convert project profile into discrete analysis tasks.
        Uses PostgreSQL for state and Redis for queuing and pub/sub.
        """
        # 1. Initialize Global Scan State in DB
        scan_id = db.create_scan(profile.get("project_id", "unknown_project"))
        print(f"[{self.name}] Initiated Scan: {scan_id}")
        
        # Announce scan start
        redis_client.publish(f"ag:events:scan_{scan_id}", json.dumps({"event": "SCAN_STARTED", "total_candidates": len(profile.get("recon_context", {}).get("entry_candidates", []))}))

        tasks_to_dispatch: List[AnalysisTaskHandoff] = []
        
        # 2. Extract and Sort Candidates (High Risk First)
        recon_ctx = profile.get("recon_context", {})
        candidates = recon_ctx.get("entry_candidates", [])
        sorted_candidates = sorted(candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)
        
        global_policies = recon_ctx.get("global_security_policies", [])
        tech_stack = recon_ctx.get("frameworks", [])
        auth_frameworks = recon_ctx.get("auth_frameworks", [])
        
        # Convert upstream evidence list to UpstreamContext format
        upstream_evidence = recon_ctx.get("upstream_evidence", [])
        empty_upstream_context: UpstreamContext = {
            "route_hints": [],
            "filter_chain_candidates": [e for e in upstream_evidence if e.get("type") == "filter_chain"],
            "security_config_refs": [e for e in upstream_evidence if e.get("type") == "security_config"],
            "pre_auth_checks": [e for e in upstream_evidence if e.get("type") == "pre_auth_check"],
            "evidence_snippets": upstream_evidence
        }
        
        # 3. Assemble and Dispatch Tasks
        for candidate in sorted_candidates:
            symbol = candidate.get("symbol", "")
            risk = candidate.get("risk_score", 0.0)
            
            # DB Write
            task_id = db.create_analysis_task(scan_id=scan_id, entry_symbol=symbol, risk_score=risk)
            
            # Construct Handoff Contract
            task_handoff: AnalysisTaskHandoff = {
                "scan_id": scan_id,
                "task_id": task_id,
                "selected_entry_symbol": symbol,
                "selected_entry_file": candidate.get("file_path", ""),
                "selected_line_range": [candidate.get("line_start", 1), candidate.get("line_end", 1)],
                "global_security_policies": global_policies,
                "tech_stack": tech_stack,
                "auth_frameworks": auth_frameworks,
                "upstream_context": empty_upstream_context,
                "attention_points": profile.get("suggested_plan", {}).get("attention_points", []),
                "budget_hint": {"max_tokens": 50000, "max_iterations": 15}
            }
            
            # Push to Redis Queue
            queue_key = f"ag:queue:analysis_tasks"
            redis_client.lpush(queue_key, json.dumps(task_handoff))
            
            tasks_to_dispatch.append(task_handoff)
            
        print(f"[{self.name}] Dispatched {len(tasks_to_dispatch)} tasks to queue.")
        redis_client.publish(f"ag:events:scan_{scan_id}", json.dumps({"event": "DISPATCH_COMPLETE", "task_count": len(tasks_to_dispatch)}))
        
        return tasks_to_dispatch
