import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from openguard.agents.recon_agent import build_recon_handoff, run_recon


class _Symbol:
    def __init__(self, symbol_id: str, file: str, start_line: int, end_line: int, annotations: list[str]) -> None:
        self.symbol_id = symbol_id
        self.class_name = symbol_id.split("#", 1)[0]
        method = symbol_id.split("#", 1)[1]
        self.method_name = method.split("(", 1)[0]
        params = method.split("(", 1)[1].rstrip(")")
        self.param_types = [x.strip() for x in params.split(",") if x.strip()]
        self.file = file
        self.start_line = start_line
        self.end_line = end_line
        self.annotations = annotations


class _CallSite:
    def __init__(self, caller_symbol_id: str, callee_name: str, arity: int) -> None:
        self.caller_symbol_id = caller_symbol_id
        self.callee_name = callee_name
        self.arity = arity


class _ClassInfo:
    def __init__(self, class_name: str, imports: list[str]) -> None:
        self.class_name = class_name
        self.imports = imports


class _Store:
    def __init__(self, symbols, callsites, classes) -> None:
        self.symbols = symbols
        self.callsites = callsites
        self.classes = classes


class _Resolver:
    def __init__(self, store: _Store) -> None:
        self.store = store

    def resolve_entry_symbol(self, entry_symbol: str, limit: int = 5):
        for one in self.store.symbols:
            if one.symbol_id == entry_symbol:
                return [
                    {
                        "symbol_id": one.symbol_id,
                        "file": one.file,
                        "start_line": one.start_line,
                        "end_line": one.end_line,
                        "annotations": one.annotations,
                        "snippet": "public String get(Long id){ return svc.get(id); }",
                    }
                ]
        return []

    def lookup_symbol(self, query: str, limit: int = 20):
        return []


class ReconAgentTests(unittest.TestCase):
    def test_build_recon_handoff_contains_upstream_evidence(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller_file = root / "UserController.java"
            security_file = root / "SecurityConfig.java"
            filter_file = root / "JwtFilter.java"
            service_file = root / "UserService.java"
            controller_file.write_text(
                "\n".join(
                    [
                        "class UserController {",
                        "  @GetMapping(\"/user/{id}\")",
                        "  public String get(Long id){ return service.get(id); }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            security_file.write_text(
                "\n".join(
                    [
                        "@EnableWebSecurity",
                        "class SecurityConfig {",
                        "  SecurityFilterChain chain(){ return null; }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            filter_file.write_text(
                "\n".join(
                    [
                        "class JwtFilter extends OncePerRequestFilter {",
                        "  void doFilterInternal(){ }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            service_file.write_text(
                "\n".join(
                    [
                        "class UserService {",
                        "  public String load(Long id){ return \"ok\"; }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            symbols = [
                _Symbol("org.demo.UserController#get(Long)", str(controller_file), 2, 3, ["@GetMapping"]),
                _Symbol("org.demo.SecurityConfig#securityFilterChain()", str(security_file), 2, 3, ["@EnableWebSecurity"]),
                _Symbol("org.demo.JwtFilter#doFilterInternal()", str(filter_file), 1, 2, []),
                _Symbol("org.demo.UserService#load(Long)", str(service_file), 1, 2, []),
            ]
            callsites = [_CallSite("org.demo.UserService#load(Long)", "get", 1)]
            classes = [
                _ClassInfo("org.demo.UserController", ["org.springframework.web.bind.annotation.GetMapping"]),
                _ClassInfo("org.demo.SecurityConfig", ["org.springframework.security.config.annotation.web.configuration.EnableWebSecurity"]),
            ]
            resolver = _Resolver(_Store(symbols, callsites, classes))
            index_file = root / ".index.json"
            index_file.write_text("{}", encoding="utf-8")
            with patch("openguard.agents.recon_agent.load_resolver", return_value=resolver):
                handoff = build_recon_handoff(
                    project_root=root,
                    index_path=index_file,
                    entry_symbol="org.demo.UserController#get(Long)",
                    top_k=3,
                )
            self.assertEqual("org.demo.UserController#get(Long)", handoff["selected_entry_symbol"])
            self.assertTrue(handoff["upstream_context"]["evidence_snippets"])
            self.assertTrue(
                handoff["upstream_context"]["filter_chain_candidates"] or handoff["upstream_context"]["security_config_refs"]
            )

    def test_run_recon_file_scope_collects_candidates(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_file = root / "MissingFunctionACUsers.java"
            target_file.write_text(
                "\n".join(
                    [
                        "class MissingFunctionACUsers {",
                        "  @PostMapping(\"/access-control/users\")",
                        "  public String addUser(User u){ return \"ok\"; }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            symbols = [
                _Symbol("org.demo.MissingFunctionACUsers#addUser(User)", str(target_file), 2, 3, ["@PostMapping"]),
            ]
            resolver = _Resolver(_Store(symbols, [], []))
            index_file = root / ".index.json"
            index_file.write_text("{}", encoding="utf-8")
            with patch("openguard.agents.recon_agent.load_resolver", return_value=resolver):
                recon = run_recon(
                    project_root=root,
                    index_path=index_file,
                    entry_symbol="",
                    file_path=target_file,
                    top_k=5,
                )
            self.assertTrue(recon["entry_candidates"])
            self.assertEqual(
                "org.demo.MissingFunctionACUsers#addUser(User)",
                recon["entry_candidates"][0]["symbol"],
            )
            self.assertIn("addUser", recon["entry_candidates"][0]["snippet"])


if __name__ == "__main__":
    unittest.main()
