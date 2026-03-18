from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, List

from openguard.rag.types import ChunkType, CodeChunk


SECURITY_INDICATOR_VOCAB = [
    "@PreAuthorize",
    "@Secured",
    "hasRole",
    "isAdmin",
    "SecurityContext",
    "@CurrentUsername",
    "HttpStatus.FORBIDDEN",
    "AccessDenied",
    "NACOS_SERVER_HEADER",
    "getUserAgent",
    "User-Agent",
    "chain.doFilter",
    "startsWith(userAgent",
]


def _security_indicators(text: str) -> List[str]:
    low = text.lower()
    hits: List[str] = []
    for token in SECURITY_INDICATOR_VOCAB:
        if token.lower() in low:
            hits.append(token)
    return sorted(set(hits))


def _make_chunk_id(file_path: Path, line_start: int, line_end: int, chunk_type: ChunkType, name: str) -> str:
    seed = f"{file_path.resolve()}:{line_start}-{line_end}:{chunk_type.value}:{name}"
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]
    return f"{chunk_type.value}:{line_start}-{line_end}:{digest}"


def _slice_lines(lines: List[str], line_start: int, line_end: int) -> str:
    s = max(1, int(line_start))
    e = max(s, int(line_end))
    return "\n".join(lines[s - 1 : e])


def _signature_from_text(text: str) -> str:
    for line in text.splitlines():
        item = line.strip()
        if item:
            return item[:300]
    return ""


def _build_chunk(
    file_path: Path,
    lines: List[str],
    chunk_type: ChunkType,
    line_start: int,
    line_end: int,
    name: str = "",
    signature: str = "",
    metadata: dict[str, Any] | None = None,
) -> CodeChunk:
    content = _slice_lines(lines, line_start, line_end)
    return CodeChunk(
        id=_make_chunk_id(file_path, line_start, line_end, chunk_type, name),
        content=content,
        file_path=str(file_path.resolve()),
        language="java",
        chunk_type=chunk_type,
        line_start=int(line_start),
        line_end=int(line_end),
        name=name,
        signature=signature or _signature_from_text(content),
        security_indicators=_security_indicators(content),
        metadata=metadata or {},
    )


def _split_with_ast(file_path: Path, text: str, lines: List[str]) -> List[CodeChunk]:
    from tree_sitter import Language, Parser
    import tree_sitter_java

    parser = Parser()
    parser.language = Language(tree_sitter_java.language())
    text_bytes = text.encode("utf-8")
    tree = parser.parse(text_bytes)
    root = tree.root_node

    chunks: List[CodeChunk] = []

    for node in root.children:
        if node.type == "package_declaration":
            chunks.append(
                _build_chunk(
                    file_path=file_path,
                    lines=lines,
                    chunk_type=ChunkType.MODULE,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    name="package",
                )
            )
        if node.type == "import_declaration":
            raw = text_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore").strip()
            chunks.append(
                _build_chunk(
                    file_path=file_path,
                    lines=lines,
                    chunk_type=ChunkType.IMPORT,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    name=raw.replace("import", "").replace("static", "").replace(";", "").strip(),
                )
            )

    def walk(node: Any) -> None:
        if node.type in {"class_declaration", "interface_declaration"}:
            name_node = node.child_by_field_name("name")
            class_name = text_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="ignore").strip() if name_node else ""
            ctype = ChunkType.INTERFACE if node.type == "interface_declaration" else ChunkType.CLASS
            chunks.append(
                _build_chunk(
                    file_path=file_path,
                    lines=lines,
                    chunk_type=ctype,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    name=class_name,
                )
            )
        if node.type in {"method_declaration", "constructor_declaration"}:
            name_node = node.child_by_field_name("name")
            method_name = (
                text_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="ignore").strip()
                if name_node
                else ""
            )
            signature = text_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore").split("{", 1)[0].strip()
            chunks.append(
                _build_chunk(
                    file_path=file_path,
                    lines=lines,
                    chunk_type=ChunkType.METHOD,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    name=method_name,
                    signature=signature[:320],
                )
            )
        for child in node.children:
            walk(child)

    walk(root)
    if not chunks:
        return []
    file_chunk = _build_chunk(
        file_path=file_path,
        lines=lines,
        chunk_type=ChunkType.FILE,
        line_start=1,
        line_end=len(lines),
        name=file_path.name,
    )
    return [file_chunk] + sorted(chunks, key=lambda x: (x.line_start, x.line_end, x.chunk_type.value))


def _match_block_end(lines: List[str], start_idx: int) -> int:
    brace = 0
    started = False
    for i in range(start_idx, len(lines)):
        line = lines[i]
        brace += line.count("{")
        if "{" in line:
            started = True
        brace -= line.count("}")
        if started and brace <= 0:
            return i + 1
    return min(len(lines), start_idx + 40)


def _split_with_regex(file_path: Path, lines: List[str]) -> List[CodeChunk]:
    chunks: List[CodeChunk] = []
    for i, line in enumerate(lines, start=1):
        striped = line.strip()
        if striped.startswith("package "):
            chunks.append(_build_chunk(file_path, lines, ChunkType.MODULE, i, i, name="package"))
        elif striped.startswith("import "):
            name = striped.replace("import", "").replace("static", "").replace(";", "").strip()
            chunks.append(_build_chunk(file_path, lines, ChunkType.IMPORT, i, i, name=name))

    class_pattern = re.compile(r"\b(class|interface)\s+([A-Za-z_]\w*)")
    method_pattern = re.compile(r"(public|protected|private|static|\s)+[\w<>\[\],\s]+\s+([A-Za-z_]\w*)\s*\(")
    for idx, line in enumerate(lines):
        line_no = idx + 1
        m_class = class_pattern.search(line)
        if m_class:
            end = _match_block_end(lines, idx)
            ctype = ChunkType.INTERFACE if m_class.group(1) == "interface" else ChunkType.CLASS
            chunks.append(_build_chunk(file_path, lines, ctype, line_no, end, name=m_class.group(2)))
            continue
        m_method = method_pattern.search(line)
        if m_method and not line.strip().startswith(("if", "for", "while", "switch", "catch")):
            end = _match_block_end(lines, idx)
            name = m_method.group(2)
            sig = line.strip()[:320]
            chunks.append(_build_chunk(file_path, lines, ChunkType.METHOD, line_no, end, name=name, signature=sig))

    file_chunk = _build_chunk(
        file_path=file_path,
        lines=lines,
        chunk_type=ChunkType.FILE,
        line_start=1,
        line_end=len(lines),
        name=file_path.name,
    )
    merged = [file_chunk] + chunks
    merged.sort(key=lambda x: (x.line_start, x.line_end, x.chunk_type.value))
    return merged


def split_java_file(file_path: Path) -> list[CodeChunk]:
    file_path = file_path.resolve()
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    if not lines:
        return []
    try:
        chunks = _split_with_ast(file_path=file_path, text=text, lines=lines)
        if chunks:
            return chunks
    except Exception:
        pass
    return _split_with_regex(file_path=file_path, lines=lines)
