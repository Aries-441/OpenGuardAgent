import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from openguard.rag.indexer import build_light_index
from openguard.rag.retriever import hybrid_retrieve


class RAGRetrieverTests(unittest.TestCase):
    def test_hybrid_retrieve_returns_scored_results(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            java = root / "DemoController.java"
            java.write_text(
                "\n".join(
                    [
                        "class DemoController {",
                        "  @PreAuthorize(\"hasRole('ADMIN')\")",
                        "  public void remove(String id){",
                        "    throw new AccessDeniedException();",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            index = build_light_index(root, root / ".light_index.json")
            results = hybrid_retrieve(
                index=index,
                entry_symbol="DemoController#remove(String)",
                query_text="authorization deny_flow role_guard",
                top_k=5,
            )
        self.assertTrue(results)
        top = results[0]
        self.assertGreaterEqual(top.score, 0.0)
        self.assertLessEqual(top.score, 1.0)
        self.assertTrue(top.file_path.endswith("DemoController.java"))
        self.assertIn(top.chunk_type.value, {"file", "class", "method", "module", "import", "interface", "unknown"})
        payload = top.to_dict()
        self.assertIn("score", payload)
        self.assertIn("chunk_type", payload)

    def test_hybrid_retrieve_prefers_entry_scope_with_dataflow_features(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            service = root / "pkg" / "UserServiceImpl.java"
            interceptor = root / "pkg" / "AuthenticateInterceptor.java"
            service.parent.mkdir(parents=True, exist_ok=True)
            service.write_text(
                "\n".join(
                    [
                        "package pkg;",
                        "class UserServiceImpl {",
                        "  int updateUser(UserInfoRequest request){",
                        "    Long targetUid = request.getId();",
                        "    Long uid = Currents.getUserId();",
                        "    return userInfoDAO.updateById(new UserInfoDO());",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            interceptor.write_text(
                "\n".join(
                    [
                        "package pkg;",
                        "class AuthenticateInterceptor {",
                        "  boolean preHandle(){",
                        "    return SecurityContext.hasRole('ADMIN');",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            index = build_light_index(root, root / ".light_index.json")
            results = hybrid_retrieve(
                index=index,
                entry_symbol="pkg.UserServiceImpl#updateUser(UserInfoRequest)",
                query_text="resource ownership update user id",
                top_k=5,
            )
        self.assertTrue(results)
        self.assertTrue(results[0].file_path.endswith("UserServiceImpl.java"))


if __name__ == "__main__":
    unittest.main()
