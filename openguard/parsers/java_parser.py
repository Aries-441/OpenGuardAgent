from pathlib import Path
from typing import List, Tuple

from ..symbol_store import CallSite, ClassInfo, SymbolDef


class JavaProjectParser:
    def __init__(self) -> None:
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_java
        except Exception as exc:
            raise RuntimeError("缂哄皯 tree-sitter 渚濊禆锛岃瀹夎 tree-sitter 涓?tree-sitter-java") from exc
        java_language = Language(tree_sitter_java.language())
        self._parser = Parser()
        self._parser.language = java_language

    def parse_project(self, project_root: Path) -> Tuple[List[SymbolDef], List[CallSite], List[ClassInfo]]:
        defs: List[SymbolDef] = []
        calls: List[CallSite] = []
        classes: List[ClassInfo] = []
        for file_path in sorted(project_root.rglob("*.java")):
            one_defs, one_calls, one_classes = self.parse_file(file_path)
            defs.extend(one_defs)
            calls.extend(one_calls)
            classes.extend(one_classes)
        return defs, calls, classes

    def parse_file(self, file_path: Path) -> Tuple[List[SymbolDef], List[CallSite], List[ClassInfo]]:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        text_bytes = text.encode("utf-8")
        tree = self._parser.parse(text_bytes)
        root = tree.root_node
        package_name = self._extract_package(root, text_bytes)
        imports = self._extract_imports(root, text_bytes)
        defs: List[SymbolDef] = []
        calls: List[CallSite] = []
        classes: List[ClassInfo] = []

        def walk(node, class_stack: List[str], class_annotations: List[str], current_method_id: str) -> None:
            node_type = node.type
            local_class_stack = class_stack
            local_class_annotations = class_annotations
            local_method_id = current_method_id
            if node_type in {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}:
                class_name_node = node.child_by_field_name("name")
                class_name = self._node_text(class_name_node, text_bytes)
                if class_name:
                    local_class_stack = class_stack + [class_name]
                    local_class_annotations = self._collect_annotations(node, text_bytes)
                    classes.append(
                        ClassInfo(
                            class_name=".".join(local_class_stack),
                            package=package_name,
                            file=str(file_path.resolve()),
                            imports=imports,
                            super_class=self._extract_super_class(node, text_bytes),
                            interfaces=self._extract_interfaces(node, text_bytes),
                        )
                    )
            if node_type in {"method_declaration", "constructor_declaration"} and local_class_stack:
                method_name = self._extract_method_name(node, text_bytes, local_class_stack[-1])
                param_types = self._extract_param_types(node, text_bytes)
                arity = len(param_types)
                class_name = ".".join(local_class_stack)
                symbol_id = f"{package_name}.{class_name}#{method_name}({','.join(param_types)})".strip(".")
                symbol = SymbolDef(
                    symbol_id=symbol_id,
                    class_name=class_name,
                    method_name=method_name,
                    param_types=param_types,
                    return_type=self._extract_return_type(node, text_bytes, local_class_stack[-1]),
                    file=str(file_path.resolve()),
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    annotations=self._collect_annotations(node, text_bytes) + local_class_annotations,
                    package=package_name,
                    imports=imports,
                )
                defs.append(symbol)
                local_method_id = symbol_id
                _ = arity
            if local_method_id:
                if node_type == "method_invocation":
                    callee_name = self._node_text(node.child_by_field_name("name"), text_bytes)
                    calls.append(
                        CallSite(
                            caller_symbol_id=local_method_id,
                            callee_name=callee_name,
                            arity=self._count_arguments(node.child_by_field_name("arguments")),
                            receiver_hint=self._node_text(node.child_by_field_name("object"), text_bytes),
                            file=str(file_path.resolve()),
                            line=node.start_point[0] + 1,
                        )
                    )
                if node_type == "object_creation_expression":
                    type_name = self._node_text(node.child_by_field_name("type"), text_bytes)
                    calls.append(
                        CallSite(
                            caller_symbol_id=local_method_id,
                            callee_name=type_name,
                            arity=self._count_arguments(node.child_by_field_name("arguments")),
                            receiver_hint=type_name,
                            file=str(file_path.resolve()),
                            line=node.start_point[0] + 1,
                        )
                    )
            for child in node.children:
                walk(child, local_class_stack, local_class_annotations, local_method_id)

        walk(root, [], [], "")
        return defs, calls, classes

    def _extract_package(self, root, text_bytes: bytes) -> str:
        for child in root.children:
            if child.type == "package_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is not None:
                    return self._node_text(name_node, text_bytes)
                raw = self._node_text(child, text_bytes)
                raw = raw.replace("package", "").replace(";", "").strip()
                return raw
        return ""

    def _extract_imports(self, root, text_bytes: bytes) -> List[str]:
        imports: List[str] = []
        for child in root.children:
            if child.type == "import_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is not None:
                    text = self._node_text(name_node, text_bytes)
                else:
                    text = self._node_text(child, text_bytes).replace("import", "").replace("static", "").replace(";", "").strip()
                if text:
                    imports.append(text)
        return imports

    def _extract_super_class(self, node, text_bytes: bytes) -> str:
        super_node = node.child_by_field_name("superclass")
        if super_node is None:
            return ""
        text = self._node_text(super_node, text_bytes)
        if text.startswith("extends "):
            return text.replace("extends ", "", 1).strip()
        return text

    def _extract_interfaces(self, node, text_bytes: bytes) -> List[str]:
        interfaces_node = node.child_by_field_name("interfaces")
        if interfaces_node is None:
            return []
        raw = self._node_text(interfaces_node, text_bytes)
        raw = raw.replace("implements", "").replace("extends", "").strip()
        if not raw:
            return []
        return [x.strip() for x in raw.split(",") if x.strip()]

    def _extract_method_name(self, node, text_bytes: bytes, class_name: str) -> str:
        if node.type == "constructor_declaration":
            return class_name
        return self._node_text(node.child_by_field_name("name"), text_bytes)

    def _extract_return_type(self, node, text_bytes: bytes, class_name: str) -> str:
        if node.type == "constructor_declaration":
            return class_name
        return self._node_text(node.child_by_field_name("type"), text_bytes)

    def _extract_param_types(self, node, text_bytes: bytes) -> List[str]:
        params_node = node.child_by_field_name("parameters")
        if params_node is None:
            return []
        params: List[str] = []
        for child in params_node.children:
            if child.type in {"formal_parameter", "spread_parameter", "receiver_parameter", "catch_formal_parameter"}:
                type_node = child.child_by_field_name("type")
                p_type = self._node_text(type_node, text_bytes)
                if p_type:
                    params.append(p_type)
        return params

    def _collect_annotations(self, node, text_bytes: bytes) -> List[str]:
        annotations: List[str] = []
        modifiers = node.child_by_field_name("modifiers")
        if modifiers is None:
            return annotations
        for child in modifiers.children:
            if child.type == "annotation":
                annotations.append(self._node_text(child, text_bytes))
        return annotations

    def _count_arguments(self, args_node) -> int:
        if args_node is None:
            return 0
        count = 0
        for child in args_node.children:
            if child.type not in {",", "(", ")"}:
                count += 1
        return count

    def _node_text(self, node, text_bytes: bytes) -> str:
        if node is None:
            return ""
        return text_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore").strip()
