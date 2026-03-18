import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from openguard.nodes import evidence_bootstrap_node
from openguard.tooling import ToolRegistry, ToolSpec


class FakeResolver:
    def resolve_entry_symbol(self, entry_symbol: str, limit: int = 4) -> List[Dict[str, Any]]:
        return [
            {
                "symbol_id": "DemoController#get(Long)",
                "file": "DemoController.java",
                "method_name": "get",
                "class_name": "DemoController",
                "resolution_confidence": 0.91,
                "snippet": "public String get(Long id){ return service.get(id); }",
            }
        ]

    def trace(self, entry_symbol: str, hops: int = 2, top_k: int = 3) -> List[Dict[str, Any]]:
        return []


class BootstrapNodeTests(unittest.TestCase):
    def test_bootstrap_tool_assisted_uses_trace_call_and_keeps_info_code(self) -> None:
        registry = ToolRegistry()
        registry.register(
            ToolSpec(
                name="trace_call",
                description="trace call",
                schema={
                    "type": "object",
                    "properties": {
                        "entry_symbol": {"type": "string"},
                        "hops": {"type": "integer"},
                        "top_k": {"type": "integer"},
                    },
                    "required": ["entry_symbol"],
                },
            ),
            lambda args: {
                "paths": [
                    {
                        "nodes": [
                            {
                                "symbol_id": "DemoService#update(Long)",
                                "file": "DemoService.java",
                                "method_name": "update",
                                "class_name": "DemoService",
                                "resolution_confidence": 0.88,
                                "snippet": "public void update(Long id){ repo.update(id); }",
                            }
                        ]
                    }
                ]
            },
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            index_path = Path(tmp_dir) / ".fake_index.json"
            index_path.write_text("{}", encoding="utf-8")
            state = {
                "entry_evidence_bootstrap_enabled": True,
                "code_snippets": [],
                "index_path": str(index_path),
                "entry_symbol": "DemoController#get(Long)",
                "llm_calls": 0,
                "tool_registry": registry,
                "tool_timeout_ms": 3000,
                "error_codes": [],
            }
            with patch("openguard.nodes.load_resolver", return_value=FakeResolver()):
                updates = evidence_bootstrap_node(state)
        self.assertEqual(0, updates.get("llm_calls"))
        self.assertEqual("structured_tool_assisted", updates.get("bootstrap_context", {}).get("selection_mode"))
        self.assertTrue(updates.get("bootstrap_context", {}).get("tool_assisted"))
        self.assertIn("AGT_BOOT_004", updates.get("bootstrap_context", {}).get("info_codes", []))
        self.assertNotIn("AGT_BOOT_004", updates.get("error_codes", []))
        self.assertLessEqual(len(updates.get("code_snippets", [])), 5)
        self.assertGreaterEqual(len(updates.get("code_snippets", [])), 2)


if __name__ == "__main__":
    unittest.main()
