import json
import re
from typing import Any, Dict, List
from pathlib import Path
from .base import BaseAgent
from openguard.core.contracts import ProjectProfileHandoff
from openguard.infra.llm_client import LLMClient
from openguard.core.tooling import ToolRegistry, ToolContext
from openguard.tools.recon_tools import register_recon_tools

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

    def run(self, project_root: Path) -> ProjectProfileHandoff:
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
                        "entry_candidates": [], # To be populated by static indexer later if needed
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
                "entry_candidates": [], "risk_files_seed": [], "upstream_evidence": [],
                "confidence": 0.1, "errors": ["Max iterations reached"]
            },
            "suggested_plan": {"attention_points": []}
        }

