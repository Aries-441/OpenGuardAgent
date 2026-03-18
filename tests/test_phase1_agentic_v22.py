import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from openguard.eval_runner import run_eval
from openguard.nodes import (
    context_retrieval_auth_first_node,
    gating_node,
    semantic_prepare_delta_node,
    semantic_refresh_decide_node,
)
from openguard.ollama_client import LLMClient


class FakeClient(LLMClient):
    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        return {
            "response": json.dumps(
                {
                    "verdict": "non-vuln",
                    "risk_level": "low",
                    "auth_evidence": ["瀛樺湪瀹堝崼"],
                    "missing_checks": [],
                    "poc_payload": "",
                    "rationale": "鍏ュ彛瀛樺湪鎺堟潈瀹堝崼銆?,
                },
                ensure_ascii=False,
            )
        }


class StubRegistry:
    def call(self, tool_name: str, arguments: Dict[str, Any], timeout_ms: int = 8000) -> Dict[str, Any]:
        if tool_name == "auth_lookup":
            return {
                "entry_present": True,
                "has_auth_neighbor": True,
                "has_sensitive_neighbor": True,
                "authz_impl_seen": True,
                "evidence": [
                    {
                        "symbol_id": "DemoController#guard",
                        "file": "DemoController.java",
                        "line_range": [10, 22],
                        "reason": "annotation_or_body",
                        "snippet": "@PreAuthorize(\"hasRole('ADMIN')\")",
                    }
                ],
            }
        if tool_name == "rag_auth_query":
            return {
                "entry_symbol": "DemoController#get(Long)",
                "rag_hit_count": 2,
                "adopted_hits": 1,
                "matched_features": ["role_guard", "annotation_guard"],
                "coverage_delta": {
                    "has_auth_neighbor": True,
                    "authz_impl_seen": True,
                    "has_sensitive_neighbor": False,
                    "high_conf_guard_hit": True,
                },
                "hits": [
                    {
                        "symbol_id": "DemoController#guard",
                        "file": "DemoController.java",
                        "line_range": [10, 22],
                        "chunk_type": "method",
                        "score": 0.91,
                        "matched_features": ["role_guard", "annotation_guard"],
                        "snippet": "@PreAuthorize(\"hasRole('ADMIN')\")",
                    }
                ],
            }
        return {}


class Phase1AgenticV22Tests(unittest.TestCase):
    def test_semantic_refresh_decide_true_false(self) -> None:
        yes = semantic_refresh_decide_node(
            {
                "semantic_refresh_enabled": True,
                "tool_history": [{"summary": {}, "reflection": {"risk_signal": "high"}}],
            }
        )
        no = semantic_refresh_decide_node(
            {
                "semantic_refresh_enabled": True,
                "tool_history": [{"summary": {}, "reflection": {"risk_signal": "low"}}],
            }
        )
        self.assertEqual("semantic_prepare_delta", yes["pending_action"]["action"])
        self.assertEqual("budget_guard", no["pending_action"]["action"])
        via_feature = semantic_refresh_decide_node(
            {
                "semantic_refresh_enabled": True,
                "tool_history": [
                    {"summary": {"matched_feature_count": 2, "adopted_hits": 1}, "reflection": {"risk_signal": "low"}}
                ],
            }
        )
        self.assertEqual("semantic_prepare_delta", via_feature["pending_action"]["action"])

    def test_unknown_not_absent_in_gating(self) -> None:
        updates = gating_node(
            {
                "relation_facts": {
                    "resource_id_user_controlled": True,
                    "sensitive_action_present": True,
                    "guard_present": False,
                },
                "retrieval_coverage": {"authz_impl_seen": False},
                "access_context": {},
                "semantic_revision": 0,
                "semantic_refresh_reason": "",
            }
        )
        self.assertEqual("absent", updates["guard_evidence_state"])
        unknown_updates = gating_node(
            {
                "relation_facts": {
                    "resource_id_user_controlled": False,
                    "sensitive_action_present": False,
                    "guard_present": False,
                },
                "retrieval_coverage": {"authz_impl_seen": True},
                "access_context": {},
                "semantic_revision": 0,
                "semantic_refresh_reason": "",
            }
        )
        self.assertEqual("unknown", unknown_updates["guard_evidence_state"])
        self.assertIn("鎺堟潈瀹堝崼鐘舵€佹湭鐭?, "".join(unknown_updates["gating_decision"]["blockers"]))

    def test_auth_first_retrieval_collects_auth_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            updates = context_retrieval_auth_first_node(
                {
                    "entry_symbol": "DemoController#get(Long)",
                    "project_root": tmp_dir,
                    "index_path": str(Path(tmp_dir) / ".missing_index.json"),
                    "extracted_context": {"auth_markers": []},
                    "code_snippets": [],
                    "code_context_docs": [],
                    "tool_registry": StubRegistry(),
                    "tool_timeout_ms": 5000,
                    "auth_lookup_enabled": True,
                    "auth_first_retrieval_enabled": True,
                }
            )
        self.assertTrue(updates["auth_context_docs"])
        self.assertTrue(updates["retrieval_coverage"]["authz_impl_seen"])
        self.assertTrue(updates["retrieval_coverage"]["high_conf_guard_hit"])
        self.assertGreaterEqual(int(updates["retrieval_coverage"].get("rag_hit_count", 0)), 1)
        self.assertGreaterEqual(int(updates["retrieval_coverage"].get("adopted_hits", 0)), 1)
        self.assertGreaterEqual(float(updates["retrieval_coverage"].get("avg_hit_score", 0.0)), 0.5)
        self.assertIn("method", updates["retrieval_coverage"].get("chunk_type_hits", {}))
        self.assertTrue(updates["retrieval_coverage"].get("coverage_delta", {}).get("has_auth_neighbor", False))
        self.assertGreaterEqual(int(updates["retrieval_coverage"].get("path_evidence_count", 0)), 1)
        self.assertTrue(updates["retrieval_coverage"].get("path_ids", []))
        auth_doc = "".join(updates["auth_context_docs"])
        self.assertIn("chunk_type", auth_doc)
        self.assertIn("score", auth_doc)

    def test_semantic_prepare_delta_consumes_matched_features(self) -> None:
        updates = semantic_prepare_delta_node(
            {
                "code_context_docs": [],
                "evidence_snippets": [],
                "retrieval_coverage": {
                    "entry_present": True,
                    "has_auth_neighbor": False,
                    "has_sensitive_neighbor": False,
                    "authz_impl_seen": False,
                },
                "tool_history": [
                    {
                        "summary": {
                            "matched_features": ["role_guard", "annotation_guard"],
                            "hits": [
                                {
                                    "score": 0.85,
                                    "matched_features": ["role_guard", "annotation_guard"],
                                }
                            ],
                        }
                    }
                ],
                "code_snippets": [
                    {
                        "file": "OrderController.java",
                        "symbol": "OrderController#update",
                        "snippet": "public void update(String id){ repo.update(id); }",
                    }
                ],
                "semantic_revision": 0,
                "semantic_refresh_reason": "tool_semantic_impact",
                "entry_symbol": "OrderController#update(String)",
            }
        )
        checks = updates["access_context"].get("auth_checks", [])
        self.assertTrue(any("hasRole" in str(x) for x in checks))

    def test_run_eval_supports_entry_symbol_and_sample_id_filters(self) -> None:
        rows = [
            {
                "id": "s1",
                "label": "non-vuln",
                "entry_symbol": "A#x()",
                "code_snippets": [{"file": "A.java", "symbol": "A#x", "snippet": "public void x(){}"}],
            },
            {
                "id": "s2",
                "label": "non-vuln",
                "entry_symbol": "B#y()",
                "code_snippets": [{"file": "B.java", "symbol": "B#y", "snippet": "public void y(){}"}],
            },
        ]
        with tempfile.TemporaryDirectory() as tmp_dir:
            data_path = Path(tmp_dir) / "eval.jsonl"
            data_path.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in rows) + "\n", encoding="utf-8")
            report = run_eval(
                data_path=data_path,
                client=FakeClient(),
                model="qwen3:8b",
                entry_symbol_filter="B#y()",
                sample_id_filter="s2",
                max_workers=1,
                index_path=Path(tmp_dir) / ".missing_index.json",
                project_root=Path(tmp_dir),
            )
        self.assertEqual(1, report["summary"]["count"])
        self.assertEqual("s2", report["rows"][0]["id"])
        self.assertEqual("B#y()", report["rows"][0]["entry_symbol"])
        self.assertIn("semantic_refresh_trigger_rate", report["summary"])
        self.assertIn("guard_evidence_state_distribution", report["summary"])
        self.assertIn("retrieval_coverage_authz_impl_seen_hit_rate", report["summary"])
        self.assertIn("avg_rag_hit_count", report["summary"])
        self.assertIn("avg_adopted_hits", report["summary"])
        self.assertIn("avg_retrieval_score", report["summary"])
        self.assertIn("avg_path_evidence_count", report["summary"])
        self.assertIn("path_evidence_hit_rate", report["summary"])
        self.assertIn("need_more_evidence_rate", report["summary"])
        self.assertIn("high_conf_chunk_hit_rate", report["summary"])
        self.assertIn("chunk_type_distribution", report["summary"])
        self.assertIn("avg_context_unrelated_file_ratio", report["summary"])
        self.assertIn("cross_lesson_mixed_context_rate", report["summary"])
        self.assertIn("high_influence_evidence_count", report["summary"])
        self.assertIn("possible_misleading_evidence_rate", report["summary"])
        self.assertIn("coverage_delta_hit_rate", report["summary"])
        self.assertIn("coverage_delta_alignment_rate", report["summary"])
        self.assertIn("relation_guard_present_rate", report["summary"])
        self.assertIn("relation_resource_controlled_rate", report["summary"])
        self.assertIn("relation_sensitive_action_rate", report["summary"])
        self.assertIn("relation_resource_sink_pair_rate", report["summary"])
        self.assertIn("bootstrap_seed_quality_available_rate", report["summary"])
        self.assertIn("candidate_guard_hit_rate", report["summary"])
        self.assertIn("candidate_sink_hit_rate", report["summary"])
        self.assertIn("candidate_final_guard_alignment_rate", report["summary"])
        self.assertIn("candidate_final_sink_alignment_rate", report["summary"])
        self.assertIn("trace_depth_eval_call_count", report["summary"])
        self.assertIn("trace_visible_hops_avg", report["summary"])
        self.assertIn("trace_benchmark_count", report["summary"])
        self.assertIn("trace_benchmark_max_hops", report["summary"])
        self.assertIn("trace_benchmark_avg_elapsed_ms", report["summary"])
        self.assertIn("trace_benchmark_avg_char_count", report["summary"])
        self.assertIn("trace_benchmark_avg_path_count", report["summary"])
        self.assertIn("lite_schema_ok_rate", report["summary"])
        self.assertIn("lite_needs_escalation_rate", report["summary"])
        self.assertIn("path_ids", report["rows"][0])
        self.assertIn("path_evidence_count", report["rows"][0])
        self.assertIn("relation_facts", report["rows"][0])
        self.assertIn("bootstrap_context", report["rows"][0])
        self.assertIn("seed_quality", report["rows"][0])
        self.assertIn("trace_depth_stats", report["rows"][0])
        self.assertIn("lite_review_flags", report["rows"][0])
        self.assertIn("retrieval_influence", report["rows"][0])


if __name__ == "__main__":
    unittest.main()
