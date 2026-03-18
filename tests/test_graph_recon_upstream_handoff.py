import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Dict

from openguard.graph import invoke_scan_graph
from openguard.ollama_client import LLMClient


class _FakeClient(LLMClient):
    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        return {"response": '{"action":"final","verdict":"non-vuln","risk_level":"low","auth_evidence":[],"missing_checks":[],"poc_payload":"","rationale":"ok"}'}


class GraphReconHandoffTests(unittest.TestCase):
    def test_recon_handoff_visible_in_report(self) -> None:
        with TemporaryDirectory() as tmp:
            result = invoke_scan_graph(
                entry_symbol="org.demo.UserController#get(Long)",
                snippets=[],
                client=_FakeClient(),
                project_root=Path(tmp),
                index_path=Path(tmp) / "missing.index",
                recon_context={
                    "frameworks": ["Spring"],
                    "auth_frameworks": ["Spring Security"],
                    "entry_candidates": [{"symbol": "org.demo.UserController#get(Long)"}],
                    "risk_files_seed": [],
                    "upstream_evidence": [],
                    "confidence": 0.7,
                    "errors": [],
                },
                recon_selected_entry={
                    "symbol": "org.demo.UserController#get(Long)",
                    "file_path": "src/UserController.java",
                    "line_start": 10,
                    "line_end": 22,
                    "snippet": "public String get(Long id){ return service.get(id); }",
                },
                upstream_context={
                    "route_hints": [{"method": "GET", "path_hint": "/user/{id}"}],
                    "filter_chain_candidates": [
                        {
                            "component": "org.demo.JwtFilter#doFilterInternal()",
                            "type": "filter_chain",
                            "file_path": "src/JwtFilter.java",
                            "line_range": [11, 30],
                            "snippet": "void doFilterInternal(...){}",
                            "relation": "runs_before_controller",
                            "confidence": 0.8,
                            "match_reason": "filter_signature_match",
                        }
                    ],
                    "security_config_refs": [],
                    "pre_auth_checks": [],
                    "evidence_snippets": [
                        {
                            "component": "org.demo.JwtFilter#doFilterInternal()",
                            "type": "filter_chain",
                            "file_path": "src/JwtFilter.java",
                            "line_range": [11, 30],
                            "snippet": "void doFilterInternal(...){}",
                            "relation": "runs_before_controller",
                            "confidence": 0.8,
                            "match_reason": "filter_signature_match",
                        }
                    ],
                },
            )
        extra = result.get("extra", {})
        self.assertTrue(extra.get("recon_enabled"))
        self.assertIn("recon_context", extra)
        self.assertIn("upstream_context", extra)
        self.assertTrue(extra.get("handoff_trace", []))
        self.assertGreaterEqual(int(extra.get("upstream_summary", {}).get("filter_chain_count", 0)), 1)
        self.assertEqual("recon_handoff", extra.get("bootstrap_context", {}).get("selection_mode"))


if __name__ == "__main__":
    unittest.main()
