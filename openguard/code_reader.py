import re
from pathlib import Path
from typing import Dict, List


class CodeReader:
    def read_file_snippet(
        self,
        file_path: str | Path,
        start_line: int,
        end_line: int,
        context_lines: int = 0,
    ) -> str:
        path = Path(file_path)
        if not path.exists():
            return f"[CodeReader] 文件不存在: {path}"
        if start_line <= 0 or end_line < start_line:
            return f"[CodeReader] 行号范围非法: {start_line}-{end_line}"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except Exception as exc:
            return f"[CodeReader] 读取失败: {path} ({exc})"
        left = max(1, start_line - max(0, context_lines))
        right = min(len(lines), end_line + max(0, context_lines))
        if left > len(lines):
            return f"[CodeReader] 起始行超出文件范围: {path}"
        return "\n".join(lines[left - 1 : right])

    def read_symbol(self, file_path: str | Path, symbol_name: str) -> str:
        path = Path(file_path)
        if not path.exists():
            return f"[CodeReader] 文件不存在: {path}"
        symbol = symbol_name.strip()
        if not symbol:
            return "[CodeReader] 符号名为空"
        try:
            text = path.read_text(encoding="utf-8")
        except Exception as exc:
            return f"[CodeReader] 读取失败: {path} ({exc})"

        method_pattern = re.compile(
            rf"(public|private|protected)[^{{;\n]*?\b{re.escape(symbol)}\s*\(",
            flags=re.MULTILINE,
        )
        class_pattern = re.compile(rf"\bclass\s+{re.escape(symbol)}\b", flags=re.MULTILINE)

        match = method_pattern.search(text)
        if not match:
            match = class_pattern.search(text)
        if not match:
            return f"[CodeReader] 未找到符号定义: {symbol} ({path})"

        start_idx = match.start()
        open_idx = text.find("{", match.end())
        if open_idx == -1:
            return f"[CodeReader] 符号存在但未找到代码块: {symbol} ({path})"

        depth = 0
        close_idx = -1
        for i in range(open_idx, len(text)):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx == -1:
            return f"[CodeReader] 花括号匹配失败: {symbol} ({path})"
        return text[start_idx : close_idx + 1].strip()

    def search_project(self, root_dir: str | Path, keyword: str) -> List[str]:
        root = Path(root_dir)
        if not root.exists():
            return []
        key = keyword.strip()
        if not key:
            return []
        class_re = re.compile(rf"\bclass\s+{re.escape(key)}\b")
        void_re = re.compile(rf"\bvoid\s+{re.escape(key)}\s*\(")
        hits: List[str] = []
        for file in root.rglob("*.java"):
            try:
                content = file.read_text(encoding="utf-8")
            except Exception:
                continue
            if class_re.search(content) or void_re.search(content):
                hits.append(str(file.resolve()))
        return sorted(set(hits))

    def find_symbol_definition(self, root_dir: str | Path, symbol: str) -> List[Dict[str, str | int]]:
        root = Path(root_dir)
        if not root.exists():
            return []
        sym = symbol.strip()
        if not sym:
            return []
        patt = re.compile(
            rf"(^\s*(class\s+{re.escape(sym)}\b|(?:public|private|protected)?\s*[A-Za-z_<>\[\],\s]+\s+{re.escape(sym)}\s*\())",
            flags=re.MULTILINE,
        )
        results: List[Dict[str, str | int]] = []
        for file in root.rglob("*.java"):
            try:
                lines = file.read_text(encoding="utf-8").splitlines()
            except Exception:
                continue
            for line_no, line in enumerate(lines, start=1):
                if patt.search(line):
                    results.append(
                        {
                            "file": str(file.resolve()),
                            "line": line_no,
                            "content": line.strip(),
                        }
                    )
                    break
            if len(results) >= 50:
                break
        return results
