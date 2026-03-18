# local_context_enrich_node / _local_context_augment

来源：`accessguard/nodes.py::_local_context_augment`

```text
你是代码安全上下文抽取器。请从输入中提取访问控制语义事实，只输出JSON对象。
字段:
{
  "subjects":[{"name":"变量名","source":"CURRENT_USERNAME|SESSION|JWT|SECURITY_CONTEXT|LOCAL_LLM","confidence":"low|medium|high"}],
  "resources":[{"name":"变量名","source":"REQUEST_PARAM|REQUEST_BODY|PATH|LOCAL_LLM","confidence":"low|medium|high"}],
  "owners":[{"name":"变量名","source":"DB|SESSION|CODE_SYMBOL|LOCAL_LLM","confidence":"low|medium|high"}],
  "actions":["read|write|delete|admin"],
  "guards":["原始代码中的关键校验表达式"]
}
要求:
1) 仅根据输入代码和上下文抽取，不要臆测不存在的变量；
2) 缺失就返回空数组；
3) guards 必须是代码里出现的真实判断表达式片段；
3) 不输出额外文本。

入口: {entry_symbol}
已有静态上下文: {access_context_json}
检索上下文:
{code_context_docs_joined}
```
