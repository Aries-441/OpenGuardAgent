import re
from pathlib import Path
from typing import Dict


PROMPT_FILE_MAP: Dict[str, str] = {
    "local_context_augment": "prompts/analysis/01_local_context_augment.md",
    "nodes_vuln_detection": "prompts/analysis/02_nodes_vuln_detection_prompt.md",
    "agent_decide": "prompts/analysis/03_agent_decide_prompt.md",
    "tool_reflection": "prompts/analysis/04_tool_reflection_prompt.md",
    "evidence_bootstrap": "prompts/analysis/05_evidence_bootstrap_prompt.md",
    "critic_main": "prompts/analysis/06_critic_prompt.md",
    "critic_second_pass_suffix": "prompts/analysis/07_critic_second_pass_suffix.md",
    "analysis_vuln_detection": "prompts/analysis/08_analysis_vuln_detection_prompt.md",
    "semantic_prepare": "prompts/analysis/09_semantic_prepare_prompt.md",
    "semantic_refresh_decide": "prompts/analysis/10_semantic_refresh_decide_prompt.md",
    "semantic_prepare_delta": "prompts/analysis/11_semantic_prepare_delta_prompt.md",
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _extract_text_block(markdown: str) -> str:
    match = re.search(r"```text\s*\n([\s\S]*?)\n```", markdown)
    if match:
        return match.group(1).strip()
    return markdown.strip()


def load_prompt_template(prompt_key: str) -> str:
    """Load a prompt template from the new prompts/analysis directory"""
    rel = PROMPT_FILE_MAP.get(prompt_key, "")
    if not rel:
        return ""
    file_path = _repo_root() / rel
    if not file_path.exists():
        return ""
    content = file_path.read_text(encoding="utf-8")
    return _extract_text_block(content)


def render_prompt(prompt_key: str, values: Dict[str, object], fallback: str) -> str:
    template = load_prompt_template(prompt_key)
    if not template:
        return fallback
    rendered = template
    for key, value in values.items():
        rendered = re.sub(r"\{" + re.escape(key) + r"\}", lambda _: str(value), rendered)
    return rendered
