import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Dict

from openguard.graph import invoke_scan_graph
from openguard.ollama_client import LLMClient


class FakeClient(LLMClient):
    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        return {"response": '{"summary":"ok","risk_signals":[],"guard_signals":[],"path_focus":["p1"]}'}


class GraphAgenticTests(unittest.TestCase):
    def test_invoke_scan_graph_returns_path_evidence(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            result = invoke_scan_graph(
                entry_symbol="DemoController#get(Long)",
                snippets=[{"file": "DemoController.java", "symbol": "DemoController#get", "snippet": "void get(){}"}],
                client=FakeClient(),
                project_root=Path(tmp_dir),
            )
        self.assertIn(result["verdict"], {"vuln", "non-vuln"})
        self.assertIn("extra", result)
        self.assertGreaterEqual(int(result["extra"].get("path_evidence_count", 0)), 1)
        self.assertTrue(result["extra"].get("path_ids", []))


if __name__ == "__main__":
    unittest.main()
