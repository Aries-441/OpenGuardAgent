from typing import Dict, Any, List
from .base import BaseAgent

class VerificationAgent(BaseAgent):
    """
    Verification Lite Agent
    Responsible for:
    1. Checking consistency of findings (file existence, line numbers)
    2. Filtering out hallucinations
    3. NOT performing active exploitation or sandbox execution
    """
    
    def __init__(self):
        super().__init__(name="verification_agent")
        
    def build_graph(self):
        # TODO: Implement Verification specific graph
        pass
