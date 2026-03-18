from typing import Dict, Any, List
from .base import BaseAgent

class AnalysisAgent(BaseAgent):
    """
    Analysis Agent
    Responsible for:
    1. Deep semantic analysis of a single entry point
    2. Executing ReAct loop (Evidence Collection -> Reasoning -> Tool Call)
    3. Generating vulnerability findings with evidence chains
    """
    
    def __init__(self):
        super().__init__(name="analysis_agent")
        
    def build_graph(self):
        # TODO: Implement Analysis specific graph (The core loop)
        pass
