from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List


class ChunkType(str, Enum):
    FILE = "file"
    MODULE = "module"
    CLASS = "class"
    FUNCTION = "function"
    METHOD = "method"
    INTERFACE = "interface"
    IMPORT = "import"
    CONFIG = "config"
    COMMENT = "comment"
    UNKNOWN = "unknown"


@dataclass
class CodeChunk:
    id: str
    content: str
    file_path: str
    language: str
    chunk_type: ChunkType
    line_start: int
    line_end: int
    name: str = ""
    signature: str = ""
    security_indicators: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "content": self.content,
            "file_path": self.file_path,
            "language": self.language,
            "chunk_type": self.chunk_type.value,
            "line_start": int(self.line_start),
            "line_end": int(self.line_end),
            "name": self.name,
            "signature": self.signature,
            "security_indicators": [str(x) for x in self.security_indicators],
            "metadata": dict(self.metadata),
        }


@dataclass
class RetrievalResult:
    chunk_id: str
    content: str
    file_path: str
    chunk_type: ChunkType
    line_start: int
    line_end: int
    score: float
    name: str = ""
    signature: str = ""
    security_indicators: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        score = float(self.score)
        if score < 0:
            score = 0.0
        if score > 1:
            score = 1.0
        return {
            "chunk_id": self.chunk_id,
            "content": self.content,
            "file_path": self.file_path,
            "chunk_type": self.chunk_type.value,
            "line_start": int(self.line_start),
            "line_end": int(self.line_end),
            "score": score,
            "name": self.name,
            "signature": self.signature,
            "security_indicators": [str(x) for x in self.security_indicators],
            "metadata": dict(self.metadata),
        }
