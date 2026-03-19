import json
import re
import uuid
from typing import Any, Dict, List, Tuple
from pathlib import Path
from .base import BaseAgent
from openguard.core.contracts import ProjectProfileHandoff, EntryCandidate, ReconContext, UpstreamEvidence, UpstreamContext
from openguard.infra.llm_client import LLMClient
from openguard.core.tooling import ToolRegistry, ToolContext
from openguard.tools.recon_tools import register_recon_tools
from openguard.infra.resolver import load_resolver
from openguard.infra.code_reader import CodeReader

def _clip(text: str, limit: int = 1200) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."

def _is_route_annotation(annotation: str) -> bool:
    token = annotation.strip()
    return token.startswith("@RequestMapping") or token.startswith("@GetMapping") or token.startswith("@PostMapping") or token.startswith("@PutMapping") or token.startswith("@DeleteMapping") or token.startswith("@PatchMapping")

def _risk_score(symbol: str, snippet: str, annotations: List[str], file_path: str) -> Tuple[float, List[str]]:
    """
    Enhanced risk scoring function with negative filtering (降噪) and parameter sniffing.
    Returns (score, tags).
    """
    score = 0.45
    tags: List[str] = []
    low = snippet.lower()
    f_low = file_path.lower()
    ann_str = " ".join(annotations).lower()

    # 1. Negative Filtering (一票否决 / 强力降权)
    # Check for strong authorization annotations
    if any(keyword in ann_str for keyword in ["@preauthorize", "@secured", "@rolesallowed", "@requirespermissions"]):
        score -= 0.40  # Massive penalty for explicitly protected endpoints
        tags.append("explicitly_protected")
        return max(0.05, min(score, 0.99)), tags

    # Check for likely read-only/status endpoints
    method_name = symbol.split("#")[-1].split("(")[0].lower()
    if method_name in ["health", "ping", "status", "config", "info"]:
        score -= 0.30
        tags.append("likely_readonly_status")

    # 2. Positive Scoring (风险加分)
    if "controller" in symbol.lower() or "controller" in f_low:
        score += 0.18
        tags.append("controller_entry")
        
    if "admin" in low or "admin" in f_low:
        score += 0.10
        tags.append("admin_surface")
        
    if any(a.strip().startswith("@RequestMapping") or a.strip().startswith("@GetMapping") or 
           a.strip().startswith("@PostMapping") or a.strip().startswith("@PutMapping") or 
           a.strip().startswith("@DeleteMapping") or a.strip().startswith("@PatchMapping") for a in annotations):
        score += 0.12
        tags.append("http_route")
        
    # Sensitive sinks/operations
    if any(x in low for x in ["delete", "update", "save", "reset", "setrole", "setadmin", "modify"]):
        score += 0.15
        tags.append("sensitive_operation")

    # 3. Parameter Sniffing (参数特征)
    # Extract parameters from symbol (e.g., "com.App#updateUser(String userId, Model model)")
    params_part = symbol.split("(")[-1].replace(")", "").lower()
    if params_part:
        if any(id_key in params_part for id_key in ["userid", "accountid", "roleid", "orderid", "id"]):
            score += 0.15
            tags.append("target_id_in_params")
        if "httpservletrequest" in params_part or "model" in params_part:
            score -= 0.05 # Minor penalty, standard MVC injection, less likely to be direct IDOR target

    return max(0.05, min(score, 0.99)), tags


def _candidate_from_record(record: Dict[str, Any]) -> EntryCandidate:
    symbol = str(record.get("symbol_id", ""))
    file_path = str(record.get("file", ""))
    start_line = int(record.get("start_line", 1) or 1)
    end_line = int(record.get("end_line", start_line) or start_line)
    snippet = str(record.get("snippet", ""))
    annotations = [str(x) for x in record.get("annotations", [])] if isinstance(record.get("annotations", []), list) else []
    score, tags = _risk_score(symbol, snippet, annotations, file_path)
    return {
        "symbol": symbol,
        "file_path": file_path,
        "line_start": start_line,
        "line_end": max(start_line, end_line),
        "risk_score": round(score, 4),
        "reason_tags": tags,
        "snippet": snippet,
    }

class ReconAgent(BaseAgent):

    """
    Reconnaissance Agent (The Scout)
    Responsible for initial project exploration, identifying frameworks,
    global security policies, and potential entry points.
    Outputs a ProjectProfileHandoff.
    """
    
    def __init__(self, client: LLMClient, model: str, max_iterations: int = 10):
        super().__init__(name="recon_agent")
        self.client = client
        self.model = model
        self.max_iterations = max_iterations
        
    def build_graph(self):
        # Recon uses a simpler ReAct loop instead of a complex graph
        pass
        
    def _parse_react_response(self, response: str) -> Dict[str, Any]:
        """Parse Thought, Action, Action Input, or Final Answer from LLM response"""
        result = {
            "thought": "",
            "action": None,
            "action_input": None,
            "is_final": False,
            "final_answer": None
        }
        
        # Extract Thought
        thought_match = re.search(r'Thought:\s*(.*?)(?=Action:|Final Answer:|$)', response, re.DOTALL)
        if thought_match:
            result["thought"] = thought_match.group(1).strip()
            
        # Extract Final Answer
        final_match = re.search(r'Final Answer:\s*(.*?)$', response, re.DOTALL)
        if final_match:
            result["is_final"] = True
            try:
                json_str = final_match.group(1).strip()
                # Clean markdown block if present
                json_str = re.sub(r'^```json\s*|```$', '', json_str).strip()
                result["final_answer"] = json.loads(json_str)
            except json.JSONDecodeError:
                result["final_answer"] = {"raw": final_match.group(1).strip()}
            return result
            
        # Extract Action and Action Input
        action_match = re.search(r'Action:\s*(\w+)', response)
        if action_match:
            result["action"] = action_match.group(1).strip()
            
        input_match = re.search(r'Action Input:\s*(.*?)(?=Thought:|Action:|Observation:|$)', response, re.DOTALL)
        if input_match:
            try:
                result["action_input"] = json.loads(input_match.group(1).strip())
            except json.JSONDecodeError:
                result["action_input"] = {}
                
        return result

    def _get_static_entry_candidates(self, index_path: Path) -> List[EntryCandidate]:
        """
        Use the static resolver to find high-risk entry points (Controllers, Mappings).
        This provides a solid foundation (Seed) so the LLM doesn't have to blind-guess.
        """
        try:
            resolver = load_resolver(unified_index_path=index_path)
            records: List[Dict[str, Any]] = []
            # Lookup common Spring MVC annotations
            for query in ["Controller", "Resource", "Mapping"]:
                records.extend(resolver.lookup_symbol(query, limit=50))
                
            dedup_records: Dict[str, Dict[str, Any]] = {}
            for rec in records:
                sid = str(rec.get("symbol_id", ""))
                if not sid:
                    continue
                prev = dedup_records.get(sid)
                if prev is None or float(rec.get("resolution_confidence", 0.0)) > float(prev.get("resolution_confidence", 0.0)):
                    dedup_records[sid] = rec
                    
            candidates = [_candidate_from_record(x) for x in dedup_records.values()]
            # Filter and sort by risk score
            candidates = [c for c in candidates if float(c.get("risk_score", 0.0)) > 0.5]
            candidates = sorted(candidates, key=lambda x: float(x.get("risk_score", 0.0)), reverse=True)[:20]
            return candidates
        except Exception as e:
            print(f"[{self.name}] Error in static entry discovery: {e}")
            return []

    def run(self, project_root: Path, index_path: Path) -> ProjectProfileHandoff:
        """
        Execute the LLM-driven reconnaissance phase using ReAct.
        """
        # 1. Setup Tool Registry
        context = ToolContext(
            project_root=project_root.resolve(),
            index_path=project_root, # Not used heavily in recon yet
            resolver=None,
            reader=None
        )
        registry = ToolRegistry(context=context)
        register_recon_tools(registry)
        
        # 1.5 Get Static Candidates (Hybrid Approach)
        print(f"[{self.name}] Running static rule-based entry point discovery...")
        static_candidates = self._get_static_entry_candidates(index_path)
        print(f"[{self.name}] Found {len(static_candidates)} potential entry points via static rules.")
        
        # 2. Load Prompt
        prompt_path = Path(__file__).parent.parent.parent / "prompts" / "recon" / "system_prompt.md"
        with open(prompt_path, "r", encoding="utf-8") as f:
            system_prompt = f.read()
            
        tool_desc = json.dumps(registry.list_tools(), indent=2)
        system_prompt = system_prompt.replace("{tool_descriptions}", tool_desc)
        
        conversation_history = system_prompt + "\n\nBegin your exploration!\n"
        
        print(f"[{self.name}] Starting exploration on {project_root.name}...")
        
        # 3. ReAct Loop
        for i in range(self.max_iterations):
            print(f"[{self.name}] Iteration {i+1}/{self.max_iterations}")
            
            response = self.client.generate(
                model=self.model,
                prompt=conversation_history,
                temperature=0.1
            )
            
            content = response.get("content", "")
            parsed = self._parse_react_response(content)
            
            print(f"  Thought: {parsed['thought'][:100]}...")
            
            if parsed["is_final"]:
                print(f"[{self.name}] Exploration complete.")
                ans = parsed.get("final_answer", {})
                
                # Transform to ProjectProfileHandoff
                return {
                    "project_id": project_root.name,
                    "scan_id": "auto-recon",
                    "recon_context": {
                        "frameworks": ans.get("tech_stack", []),
                        "auth_frameworks": ans.get("auth_frameworks", []),
                        "global_security_policies": ans.get("global_security_policies", []),
                        "entry_candidates": static_candidates, # Use the statically discovered candidates as the foundation
                        "risk_files_seed": ans.get("high_risk_files", []),
                        "upstream_evidence": [],
                        "confidence": 0.8,
                        "errors": []
                    },
                    "suggested_plan": {
                        "attention_points": ans.get("suggested_attention_points", [])
                    }
                }
                
            if parsed["action"]:
                print(f"  Action: {parsed['action']} with args {parsed['action_input']}")
                conversation_history += f"{content}\n"
                
                try:
                    tool_result = registry.call(parsed["action"], parsed.get("action_input", {}))
                    observation = json.dumps(tool_result.get("data", tool_result), ensure_ascii=False)
                except Exception as e:
                    observation = f"Error executing tool: {str(e)}"
                    
                print(f"  Observation: {observation[:100]}...")
                conversation_history += f"Observation: {observation}\n"
            else:
                conversation_history += f"{content}\nObservation: Invalid format. Please use 'Action:' and 'Action Input:'\n"

        print(f"[{self.name}] Reached max iterations. Forcing exit.")
        return {
            "project_id": project_root.name,
            "scan_id": "auto-recon-timeout",
            "recon_context": {
                "frameworks": [], "auth_frameworks": [], "global_security_policies": [],
                "entry_candidates": static_candidates, "risk_files_seed": [], "upstream_evidence": [],
                "confidence": 0.1, "errors": ["Max iterations reached"]
            },
            "suggested_plan": {"attention_points": []}
        }

