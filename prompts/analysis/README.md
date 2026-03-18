# AccessGuard LLM 节点提示词清单

本目录按“调用节点”拆分保存提示词，便于后续独立维护。

## 节点与文件映射

1. `local_context_enrich_node` → `01_local_context_augment.md`
2. `vuln_detection_node`（旧链路，当前主图未接线）→ `02_nodes_vuln_detection_prompt.md`
3. `agent_decide_node`（agentic 决策）→ `03_agent_decide_prompt.md`
4. `_reflect_tool_result`（tool_execute 内反思）→ `04_tool_reflection_prompt.md`
5. `evidence_bootstrap_node`（规则优先，模板当前未接线）→ `05_evidence_bootstrap_prompt.md`
6. `critic_node`（审核）→ `06_critic_prompt.md`
7. `critic_node` 二次调用附加段 → `07_critic_second_pass_suffix.md`
8. `analyze_sample`（analysis 直连评测链路）→ `08_analysis_vuln_detection_prompt.md`
9. `semantic_prepare`（语义准备模板）→ `09_semantic_prepare_prompt.md`
10. `semantic_refresh_decide`（语义刷新决策模板）→ `10_semantic_refresh_decide_prompt.md`
11. `semantic_prepare_delta`（语义增量刷新模板）→ `11_semantic_prepare_delta_prompt.md`

## 代码来源

- `accessguard/nodes.py`
- `accessguard/analysis.py`
