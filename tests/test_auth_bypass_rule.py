import unittest

from openguard.nodes import _build_gating_decision, _build_rule_decision, _infer_relation_facts


class AuthBypassRuleTests(unittest.TestCase):
    def test_detect_pre_auth_allow_on_untrusted_input(self) -> None:
        snippets = [
            {
                "snippet": """
public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
        throws IOException, ServletException {
    HttpServletRequest req = (HttpServletRequest) request;
    String userAgent = WebUtils.getUserAgent(req);
    if (StringUtils.startsWith(userAgent, Constants.NACOS_SERVER_HEADER)) {
        chain.doFilter(request, response);
        return;
    }
    if (method.isAnnotationPresent(Secured.class)) {
        authManager.authenticate(req);
    }
}
"""
            }
        ]
        access_context = {
            "subjects": [],
            "resources": [],
            "owners": [],
            "actions": [],
            "auth_checks": [],
        }
        relation = _infer_relation_facts(access_context, snippets)
        self.assertTrue(relation.get("pre_auth_allow_on_untrusted_input"))
        gating = _build_gating_decision(relation, "unknown")
        decision = _build_rule_decision(access_context, relation, gating)
        self.assertEqual("vuln", decision["verdict"])
        self.assertEqual("high", decision["risk_level"])

    def test_detect_generic_header_trust_bypass_pattern(self) -> None:
        snippets = [
            {
                "snippet": """
public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) {
    HttpServletRequest req = (HttpServletRequest) request;
    String source = req.getHeader("X-Internal-Source");
    if (StringUtils.equals(source, "trusted")) {
        chain.doFilter(request, response);
        return;
    }
    authenticate(req);
}
"""
            }
        ]
        access_context = {"subjects": [], "resources": [], "owners": [], "actions": [], "auth_checks": []}
        relation = _infer_relation_facts(access_context, snippets)
        self.assertTrue(relation.get("pre_auth_allow_on_untrusted_input"))


if __name__ == "__main__":
    unittest.main()
