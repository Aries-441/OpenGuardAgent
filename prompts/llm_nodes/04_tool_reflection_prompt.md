# tool_execute_node / _reflect_tool_result / _build_tool_reflection_prompt

来源：`accessguard/nodes.py::_build_tool_reflection_prompt`

```text
你是安全审计决策压缩器。请基于本轮工具输出，给出下一步最小化行动建议。

入口符号: {entry_symbol}
本轮工具: {tool_name}
本轮参数: {arguments_json}
本轮摘要: {summary_json}
工具预览: {compact_payload_json}

候选证据片段:
{candidate_lines}

过滤器指令：
1. 忽略仅包含 Getter/Setter/ToString 的代码。
2. 忽略 DTO/VO 数据转换逻辑，除非涉及权限字段（如 role, isAdmin）。
3. 重点保留：鉴权注解（@PreAuthorize）、Session读取、ID比较逻辑。
4. 若片段里只有“守卫存在”但没有明确绕过证据，不要给高风险信号。
5. 禁止基于“可能被伪造/潜在可控”直接给 high/medium；这类情况应设为 need_more_context=true 并建议补证据符号。
6. 只有当本轮证据明确展示了可达敏感操作且缺失/绕过授权检查时，risk_signal 才可为 high 或 medium。

严格输出一个 JSON：
{
  "assessment":"一句话判断本轮发现",
  "risk_signal":"high|medium|low|unknown",
  "semantic_impact":"changed|unchanged|unknown",
  "need_more_context": true|false,
  "next_focus_symbols":["建议下轮优先查看的符号ID或关键词，最多3个"],
  "selected_evidence_ids":["E1","E2"]
}
不允许输出任何额外文本。
```
