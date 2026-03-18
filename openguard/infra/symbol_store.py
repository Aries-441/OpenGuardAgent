import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class SymbolDef:
    symbol_id: str
    class_name: str
    method_name: str
    param_types: List[str]
    return_type: str
    file: str
    start_line: int
    end_line: int
    annotations: List[str]
    package: str
    imports: List[str]


@dataclass
class CallSite:
    caller_symbol_id: str
    callee_name: str
    arity: int
    receiver_hint: str
    file: str
    line: int


@dataclass
class ResolvedEdge:
    caller_symbol_id: str
    callee_symbol_id: str
    confidence: float
    rule: str


@dataclass
class ClassInfo:
    class_name: str
    package: str
    file: str
    imports: List[str]
    super_class: str
    interfaces: List[str]


class SymbolStore:
    def __init__(
        self,
        symbols: List[SymbolDef] | None = None,
        callsites: List[CallSite] | None = None,
        classes: List[ClassInfo] | None = None,
        source_root: str = "",
        lang: str = "java",
    ) -> None:
        self.source_root = source_root
        self.lang = lang
        self.symbols = symbols or []
        self.callsites = callsites or []
        self.classes = classes or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": 2,
            "source_root": self.source_root,
            "lang": self.lang,
            "symbol_count": len(self.symbols),
            "callsite_count": len(self.callsites),
            "class_count": len(self.classes),
            "symbols": [asdict(x) for x in self.symbols],
            "callsites": [asdict(x) for x in self.callsites],
            "classes": [asdict(x) for x in self.classes],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SymbolStore":
        symbols = [SymbolDef(**x) for x in data.get("symbols", [])]
        callsites = [CallSite(**x) for x in data.get("callsites", [])]
        classes = [ClassInfo(**x) for x in data.get("classes", [])]
        return cls(
            symbols=symbols,
            callsites=callsites,
            classes=classes,
            source_root=str(data.get("source_root", "")),
            lang=str(data.get("lang", "java")),
        )

    def save(self, output_path: Path) -> Dict[str, Any]:
        payload = self.to_dict()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return payload

    @classmethod
    def load(cls, index_path: Path) -> "SymbolStore":
        data = json.loads(index_path.read_text(encoding="utf-8"))
        if isinstance(data.get("symbol_store"), dict):
            data = dict(data.get("symbol_store", {}))
        symbols = data.get("symbols")
        if not isinstance(symbols, list):
            raise ValueError("invalid unified-index: missing symbols list")
        return cls.from_dict(data)

    @classmethod
    def from_legacy_dict(cls, data: Dict[str, Any]) -> "SymbolStore":
        symbols: List[SymbolDef] = []
        legacy = data.get("symbols", {})
        for symbol_name, refs in legacy.items():
            for ref in refs:
                file_path = str(ref.get("file", ""))
                method_name = str(symbol_name)
                class_name = str(ref.get("symbol", "")).split("#")[0] if "#" in str(ref.get("symbol", "")) else ""
                symbol_id = f"{class_name}#{method_name}()".strip("#")
                symbols.append(
                    SymbolDef(
                        symbol_id=symbol_id,
                        class_name=class_name,
                        method_name=method_name,
                        param_types=[],
                        return_type="",
                        file=file_path,
                        start_line=1,
                        end_line=1,
                        annotations=[],
                        package="",
                        imports=[],
                    )
                )
        return cls(symbols=symbols, callsites=[], classes=[], source_root=str(data.get("source", "")), lang="java")
