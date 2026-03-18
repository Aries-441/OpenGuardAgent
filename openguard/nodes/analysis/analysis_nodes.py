import json
from typing import Dict, Any, List
from openguard.core.analysis import _extract_json_object, _heuristic_verdict
from openguard.infra.llm_client import LLMClient
from openguard.core.prompt_templates import render_prompt
from openguard.core.state import AgentState

def build_decide_prompt(state: AgentState) -> str:
    # Logic moved from nodes.py _build_decide_prompt
    tool_history_text = "\n".join(
        [
            json.dumps(
                {
                    "round": item.get("round", 0),
                    "tool_name": item.get("tool_name", ""),
                    "status": item.get("status", ""),
                    "error_code": item.get("error_code", ""),
                    "summary": item.get("summary", {}),
                },
                ensure_ascii=False,
            )
            for item in state.get("tool_history", [])[-4:]
        ]
    )
    if not tool_history_text:
        tool_history_text = "无"
        
    analysis_notes_text = "\n".join(
        [
            json.dumps(
                {
                    "round": item.get("round", 0),
                    "tool_name": item.get("tool_name", ""),
                    "assessment": item.get("assessment", ""),
                    "risk_signal": item.get("risk_signal", "unknown"),
                    "need_more_context": item.get("need_more_context", True),
                    "next_focus_symbols": item.get("next_focus_symbols", []),
                },
                ensure_ascii=False,
            )
            for item in state.get("analysis_notes", [])[-4:]
        ]
    )
    if not analysis_notes_text:
        analysis_notes_text = "无"
    
    critic_feedback_text = ""
    if state.get("critic_history"):
        critic_feedback_text = "\n\n来自 Critic 的审核反馈 (必须重视):\n" + "\n".join(
            [
                f"- Round {item.get('round')}: [{item.get('decision')}] {item.get('critique')}"
                for item in state.get("critic_history", [])
            ]
        )

    snippets = state["code_snippets"]
    snippet_text = "\n\n".join(
        [
            f"[{idx + 1}] file={s.get('file','')}, symbol={s.get('symbol','')}\n{str(s.get('snippet',''))[:1000]}"
            for idx, s in enumerate(snippets[:2])
        ]
    )
    
    tools_schema = json.dumps(state.get("tools_schema", []), ensure_ascii=False)
    
    semantic_state = json.dumps(
        {
            "access_context": state.get("access_context", {}),
            "relation_facts": state.get("relation_facts", {}),
            "missing_fact_types": state.get("missing_fact_types", []),
            "missing_fact_strategy": state.get("missing_fact_strategy", {}),
            "gating_decision": state.get("gating_decision", {}),
            "rule_decision": state.get("rule_decision", {}),
            "local_context_aug": {
                "attempted": bool(state.get("local_context_aug", {}).get("attempted", False)),
                "error": str(state.get("local_context_aug", {}).get("error", ""))[:160],
            },
        },
        ensure_ascii=False,
    )
    
    # Use fallback prompt if template rendering fails or is missing
    fallback_prompt = f"""你是应用安全审计助手。你必须仅输出一个 JSON 对象，且 action 只能是 tool 或 final。

可用工具定义如下：
{tools_schema}

当前状态：
- entry_symbol: {state["entry_symbol"]}
- round: {state.get("round", 0)} / {state.get("max_rounds", 0)}
- tool_calls: {state.get("tool_calls", 0)} / {state.get("tool_budget", 0)}
- 已发生错误码: {state.get("error_codes", [])}
- 可计算语义层: {semantic_state}

最近工具调用记录：
{tool_history_text}

最近工具语义分析：
{analysis_notes_text}{critic_feedback_text}

代码片段：
{snippet_text}

协议要求：
1) 目标：只关注越权（IDOR/BAC）漏洞。
2) 信任边界：Session/Context 中的身份信息是可信的。
3) 入口点上下文约束：必须严格以 entry_symbol 为唯一分析起点。
4) 安全属性继承原则：上游函数的安全检查自动覆盖下游函数。
5) 若需要更多证据，输出 action=tool。
6) 若证据足够，输出 action=final。
"""
    return render_prompt(
        "agent_decide",
        {
            "tools_schema_json": tools_schema,
            "entry_symbol": state["entry_symbol"],
            "round": state.get("round", 0),
            "max_rounds": state.get("max_rounds", 0),
            "tool_calls": state.get("tool_calls", 0),
            "tool_budget": state.get("tool_budget", 0),
            "error_codes": state.get("error_codes", []),
            "semantic_state_json": semantic_state,
            "tool_history_text": tool_history_text,
            "analysis_notes_text": analysis_notes_text,
            "critic_feedback_text": critic_feedback_text,
            "snippet_text": snippet_text,
        },
        fallback=fallback_prompt,
    )

def extract_action_json(raw_output: str) -> Dict[str, Any]:
    obj = _extract_json_object(raw_output)
    if not isinstance(obj, dict):
        raise ValueError("action payload must be dict")
    return obj
