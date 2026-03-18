import json
import unittest

from openguard.nodes import _merge_docs


class NodesContextQualityTests(unittest.TestCase):
    def test_merge_docs_semantic_dedup(self) -> None:
        existing = [
            json.dumps(
                {
                    "source": "recon_upstream",
                    "component": "pkg.AuthenticateInterceptor#preHandle(HttpServletRequest,HttpServletResponse,Object)",
                    "file_path": "/tmp/AuthenticateInterceptor.java",
                    "line_range": [58, 98],
                    "snippet": "if (user == null) return unauthorized;",
                },
                ensure_ascii=False,
            )
        ]
        incoming = [
            json.dumps(
                {
                    "source_tool": "auth_lookup",
                    "symbol_id": "pkg.AuthenticateInterceptor#preHandle(HttpServletRequest,HttpServletResponse,Object)",
                    "file": "/tmp/AuthenticateInterceptor.java",
                    "line_range": [58, 98],
                    "snippet": "if (user == null) return unauthorized;",
                },
                ensure_ascii=False,
            )
        ]
        merged = _merge_docs(existing, incoming, limit=10, entry_symbol="pkg.UserController#update(UserInfoRequest)", layered=True)
        self.assertEqual(1, len(merged))

    def test_merge_docs_layered_budget(self) -> None:
        entry_symbol = "pkg.UserController#update(UserInfoRequest)"
        incoming = [
            json.dumps({"symbol_id": entry_symbol, "file": "/tmp/UserController.java", "line_range": [1, 12], "snippet": "public Integer update(...) { return service.updateUser(req);}"}),
            json.dumps({"symbol_id": "pkg.UserServiceImpl#updateUser(UserInfoRequest)", "file": "/tmp/UserServiceImpl.java", "line_range": [40, 88], "snippet": "Long targetUid = request.getId(); userInfoDAO.updateById(patch);"}),
            json.dumps({"symbol_id": "pkg.RoleInterceptor#preHandle(HttpServletRequest,HttpServletResponse,Object)", "file": "/tmp/RoleInterceptor.java", "line_range": [10, 38], "snippet": "@RequireRole(RoleType.ADMINISTRATOR)"}),
            json.dumps({"source_tool": "recon_upstream", "type": "interceptor", "symbol_id": "pkg.AuthenticateInterceptor#preHandle()", "file": "/tmp/AuthenticateInterceptor.java", "line_range": [20, 70], "snippet": "security context auth token check"}),
            json.dumps({"source_tool": "recon_upstream", "type": "interceptor", "symbol_id": "pkg.LogPrintInterceptor#preHandle()", "file": "/tmp/LogPrintInterceptor.java", "line_range": [20, 70], "snippet": "log request"}),
            json.dumps({"source_tool": "recon_upstream", "type": "interceptor", "symbol_id": "pkg.ExposeApiHeaderInterceptor#preHandle()", "file": "/tmp/ExposeApiHeaderInterceptor.java", "line_range": [20, 70], "snippet": "header equals check"}),
            json.dumps({"source_tool": "recon_upstream", "type": "interceptor", "symbol_id": "pkg.FileTransferNotifyInterceptor#beforeHandshake()", "file": "/tmp/FileTransferNotifyInterceptor.java", "line_range": [20, 70], "snippet": "ws token check"}),
        ]
        merged = _merge_docs([], incoming, limit=8, entry_symbol=entry_symbol, layered=True)
        payloads = [json.loads(x) for x in merged]
        layers = [str(x.get("layer", "")) for x in payloads]
        self.assertIn("entry_core", layers)
        self.assertIn("data_flow_core", layers)
        self.assertLessEqual(layers.count("authn_or_global_guard"), 3)
        self.assertLessEqual(len(payloads), 8)


if __name__ == "__main__":
    unittest.main()
