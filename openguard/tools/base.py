from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict


@dataclass
class ToolContext:
    project_root: Path
    index_path: Path
    resolver: Any
    reader: Any
    rag_index_path: Path | None = None
    extras: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolResultPayload:
    ok: bool
    code: str
    message: str
    data: Dict[str, Any]
    error: Dict[str, Any]
    next_actions: list[str]
    duration_ms: int
    tool_name: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "ok": bool(self.ok),
            "code": str(self.code),
            "message": str(self.message),
            "data": dict(self.data) if isinstance(self.data, dict) else {},
            "error": dict(self.error) if isinstance(self.error, dict) else {},
            "next_actions": [str(x) for x in self.next_actions],
            "duration_ms": int(self.duration_ms),
            "tool_name": str(self.tool_name),
            "metadata": dict(self.metadata) if isinstance(self.metadata, dict) else {},
        }
        if isinstance(result["data"], dict):
            for key, value in result["data"].items():
                if key not in result:
                    result[key] = value
        return result


class OpenGuardTool(ABC):
    name: str
    description: str
    args_schema: Dict[str, Any]

    def __init__(self, context: ToolContext) -> None:
        self.context = context

    @abstractmethod
    def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError()

    def execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        started = time.perf_counter()
        try:
            payload = self._execute(arguments)
            duration_ms = int((time.perf_counter() - started) * 1000)
            return ToolResultPayload(
                ok=True,
                code="AGT_TOOL_OK",
                message="ok",
                data=payload if isinstance(payload, dict) else {},
                error={},
                next_actions=[],
                duration_ms=duration_ms,
                tool_name=self.name,
                metadata={},
            ).to_dict()
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            code = str(getattr(exc, "code", "AGT_TOOL_004"))
            message = str(getattr(exc, "message", f"tool execution failed: {self.name}"))
            detail = getattr(exc, "detail", {})
            retryable = bool(getattr(exc, "retryable", True))
            return ToolResultPayload(
                ok=False,
                code=code,
                message=message,
                data={},
                error=detail if isinstance(detail, dict) else {"reason": str(exc)},
                next_actions=["retry"] if retryable else [],
                duration_ms=duration_ms,
                tool_name=self.name,
                metadata={},
            ).to_dict()


class FunctionToolAdapter(OpenGuardTool):
    def __init__(
        self,
        *,
        name: str,
        description: str,
        args_schema: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Dict[str, Any]],
        context: ToolContext,
    ) -> None:
        super().__init__(context=context)
        self.name = name
        self.description = description
        self.args_schema = args_schema
        self._handler = handler

    def _execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        result = self._handler(arguments)
        if not isinstance(result, dict):
            raise TypeError("tool result must be a dict")
        return result
