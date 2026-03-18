from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field

@dataclass
class AgentState:
    """Base state for all agents"""
    messages: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

class BaseAgent(ABC):
    """Abstract base class for all OpenGuard agents"""
    
    def __init__(self, name: str):
        self.name = name
        
    @abstractmethod
    def build_graph(self):
        """Build the LangGraph state machine for this agent"""
        pass
        
    def get_name(self) -> str:
        return self.name
