import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from openguard.tooling import ToolError, ToolRegistry, ToolSpec, build_default_tool_registry


class _FakeResolver:
    def lookup_symbol(self, query: str, limit: int = 20):
        return []

    def resolve_entry_symbol(self, symbol: str, limit: int = 1):
        return []

    def trace(self, entry_symbol: str, hops: int = 2, top_k: int = 3):
        return []

    def package_context(self, entry_symbol: str, project_root: Path, max_hops: int = 2, top_k: int = 3):
        return []


class ToolingTests(unittest.TestCase):
    def test_unregistered_tool_returns_expected_error_code(self) -> None:
        registry = ToolRegistry()
        with self.assertRaises(ToolError) as ctx:
            registry.call("missing_tool", {})
        self.assertEqual("AGT_TOOL_001", ctx.exception.code)

    def test_invalid_argument_returns_expected_error_code(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="lookup_symbol",
                description="test",
                schema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                    "required": ["query"],
                },
            ),
            lambda args: {"ok": True},
        )
        with self.assertRaises(ToolError) as ctx:
            registry.call("lookup_symbol", {"query": "user", "limit": 100})
        self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_auth_lookup_protocol_validation(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="auth_lookup",
                description="test",
                schema={
                    "type": "object",
                    "properties": {
                        "entry_symbol": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 2, "maximum": 12},
                    },
                    "required": ["entry_symbol"],
                },
            ),
            lambda args: {"ok": True},
        )
        with self.assertRaises(ToolError) as ctx:
            registry.call("auth_lookup", {"entry_symbol": "A#x()", "limit": 1})
        self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_read_symbol_batch_protocol_validation(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="read_symbol_batch",
                description="test",
                schema={
                    "type": "object",
                    "properties": {
                        "symbol_ids": {"type": "array"},
                        "context_lines": {"type": "integer", "minimum": 0, "maximum": 10},
                    },
                    "required": ["symbol_ids"],
                },
            ),
            lambda args: {"ok": True},
        )
        with self.assertRaises(ToolError) as ctx:
            registry.call("read_symbol_batch", {"symbol_ids": "A#x"})
        self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_read_file_chunk_protocol_validation(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="read_file_chunk",
                description="test",
                schema={
                    "type": "object",
                    "properties": {
                        "file": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1},
                        "end_line": {"type": "integer", "minimum": 1},
                    },
                    "required": ["file", "start_line", "end_line"],
                },
            ),
            lambda args: {"ok": True},
        )
        with self.assertRaises(ToolError) as ctx:
            registry.call("read_file_chunk", {"file": "a.java", "start_line": 0, "end_line": 10})
        self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_rag_auth_query_protocol_validation(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="rag_auth_query",
                description="test",
                schema={
                    "type": "object",
                    "properties": {
                        "entry_symbol": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 12},
                    },
                    "required": ["entry_symbol"],
                },
            ),
            lambda args: {"ok": True},
        )
        with self.assertRaises(ToolError) as ctx:
            registry.call("rag_auth_query", {"entry_symbol": "A#x()", "limit": 0})
        self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_read_file_chunk_rejects_out_of_root(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            inside = root / "Demo.java"
            outside = root.parent / "Outside.java"
            inside.write_text("class Demo {\n}\n", encoding="utf-8")
            outside.write_text("class Outside {\n}\n", encoding="utf-8")
            with patch("openguard.tooling.load_resolver", return_value=_FakeResolver()):
                registry = build_default_tool_registry(index_path=inside, project_root=root)
            with self.assertRaises(ToolError) as ctx:
                registry.call(
                    "read_file_chunk",
                    {"file": str(outside), "start_line": 1, "end_line": 1},
                )
            self.assertEqual("AGT_TOOL_002", ctx.exception.code)

    def test_read_file_chunk_returns_resolved_real_path(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            src = root / "Demo.java"
            src.write_text("class Demo {\n  void x() {}\n}\n", encoding="utf-8")
            with patch("openguard.tooling.load_resolver", return_value=_FakeResolver()):
                registry = build_default_tool_registry(index_path=src, project_root=root)
            result = registry.call("read_file_chunk", {"file": "Demo.java", "start_line": 1, "end_line": 2})
            self.assertIn("ok", result)
            self.assertIn("code", result)
            self.assertIn("data", result)
            self.assertIn("resolved_real_path", result)
            self.assertEqual(str(src.resolve()), str(result["resolved_real_path"]))
            self.assertEqual(str(src.resolve()), str(result["data"]["resolved_real_path"]))

    def test_rag_auth_query_returns_structured_hits(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            index_path = root / ".idx.json"
            index_path.write_text("{}", encoding="utf-8")
            java = root / "DemoController.java"
            java.write_text(
                "\n".join(
                    [
                        "import org.springframework.security.access.prepost.PreAuthorize;",
                        "class DemoController {",
                        "  @PreAuthorize(\"hasRole('ADMIN')\")",
                        "  void update(String id){",
                        "    if (id == null) throw new AccessDeniedException(\"x\");",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            with patch("openguard.tooling.load_resolver", return_value=_FakeResolver()):
                registry = build_default_tool_registry(index_path=index_path, project_root=root)
            result = registry.call("rag_auth_query", {"entry_symbol": "DemoController#update(String)", "top_k": 4})
            self.assertTrue(result.get("ok", False))
            self.assertEqual("rag_auth_query", result.get("tool_name", ""))
            self.assertIn("hits", result)
            self.assertIn("coverage_delta", result)
            self.assertGreaterEqual(result.get("rag_hit_count", 0), 1)
            self.assertIn("hits", result.get("data", {}))
            hit = result["hits"][0]
            for key in ["symbol_id", "file", "line_range", "chunk_type", "score", "matched_features", "snippet"]:
                self.assertIn(key, hit)

    def test_auth_lookup_does_not_treat_global_auth_as_authz_impl(self) -> None:
        class _AuthResolver(_FakeResolver):
            def trace(self, entry_symbol: str, hops: int = 2, top_k: int = 3):
                return [
                    {
                        "call_path": [entry_symbol, "pkg.AuthenticateInterceptor#preHandle(HttpServletRequest,HttpServletResponse,Object)"],
                        "resolution_confidence": 0.85,
                        "nodes": [
                            {
                                "symbol_id": entry_symbol,
                                "file": "src/UserController.java",
                                "start_line": 10,
                                "end_line": 20,
                                "snippet": "public Integer update(UserInfoRequest request){ return userService.updateUser(request); }",
                                "resolution_confidence": 1.0,
                            },
                            {
                                "symbol_id": "pkg.AuthenticateInterceptor#preHandle(HttpServletRequest,HttpServletResponse,Object)",
                                "file": "src/AuthenticateInterceptor.java",
                                "start_line": 30,
                                "end_line": 80,
                                "snippet": "if (token == null) return unauthorized; SecurityContext.set(user);",
                                "resolution_confidence": 0.82,
                            },
                        ],
                    }
                ]

        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            index_path = root / ".idx.json"
            index_path.write_text("{}", encoding="utf-8")
            with patch("openguard.tooling.load_resolver", return_value=_AuthResolver()):
                registry = build_default_tool_registry(index_path=index_path, project_root=root)
            result = registry.call("auth_lookup", {"entry_symbol": "pkg.UserController#update(UserInfoRequest)", "limit": 6})
            self.assertTrue(result.get("ok", False))
            self.assertTrue(result.get("has_auth_neighbor", False))
            self.assertFalse(result.get("authz_impl_seen", True))

    def test_trace_call_includes_depth_eval_and_extra_visible_hop(self) -> None:
        class _TraceResolver(_FakeResolver):
            def __init__(self) -> None:
                self.calls = []

            def trace(self, entry_symbol: str, hops: int = 2, top_k: int = 3):
                self.calls.append((entry_symbol, hops, top_k))
                return [
                    {
                        "call_path": [f"{entry_symbol}:{i}" for i in range(hops + 1)],
                        "resolution_confidence": 0.8,
                        "nodes": [],
                    }
                ]

        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            index_path = root / ".idx.json"
            index_path.write_text("{}", encoding="utf-8")
            resolver = _TraceResolver()
            with patch("openguard.tooling.load_resolver", return_value=resolver):
                registry = build_default_tool_registry(index_path=index_path, project_root=root)
            result = registry.call("trace_call", {"entry_symbol": "Demo#x()", "hops": 2, "top_k": 3})
            self.assertTrue(result.get("ok", False))
            self.assertIn("trace_depth_eval", result)
            self.assertEqual(3, int(result["trace_depth_eval"].get("visible_hops", 0)))
            self.assertEqual(2, int(result["trace_depth_eval"].get("requested_hops", 0)))
            self.assertTrue(isinstance(result["trace_depth_eval"].get("benchmark", []), list))
            self.assertGreaterEqual(len(result["trace_depth_eval"].get("benchmark", [])), 1)
            self.assertGreaterEqual(len(resolver.calls), 2)


if __name__ == "__main__":
    unittest.main()
