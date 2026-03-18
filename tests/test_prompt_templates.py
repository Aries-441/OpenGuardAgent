import unittest
from unittest.mock import patch

from openguard.prompt_templates import PROMPT_FILE_MAP, load_prompt_template, render_prompt


class PromptTemplateTests(unittest.TestCase):
    def test_render_prompt_allows_backslash_text(self) -> None:
        template = "Path={path}\nSnippet={snippet}"
        values = {
            "path": r"C:\Projects\OpenGuardAgent",
            "snippet": r"regex \D+ owner\w+",
        }
        with patch("openguard.prompt_templates.load_prompt_template", return_value=template):
            rendered = render_prompt("local_context_augment", values, fallback="fallback")
        self.assertIn(r"C:\Projects\OpenGuardAgent", rendered)
        self.assertIn(r"regex \D+ owner\w+", rendered)

    def test_render_prompt_preserves_dollar_text(self) -> None:
        template = "text={payload}"
        values = {"payload": r"value$1 \n keep"}
        with patch("openguard.prompt_templates.load_prompt_template", return_value=template):
            rendered = render_prompt("agent_decide", values, fallback="fallback")
        self.assertEqual("text=value$1 \\n keep", rendered)

    def test_v22_prompt_keys_and_files_exist(self) -> None:
        for key in ["semantic_prepare", "semantic_refresh_decide", "semantic_prepare_delta"]:
            self.assertIn(key, PROMPT_FILE_MAP)
            self.assertTrue(load_prompt_template(key))


if __name__ == "__main__":
    unittest.main()
