import json
import re
from typing import Any, Dict, List, Tuple

from openguard.infra.llm_client import LLMClient
from .prompt_templates import render_prompt
from .state import ScanResult


def _normalize_label(value: str) -> str:
    low = value.strip().lower()
    if low in {"vuln", "vulnerable", "vulnerability"}:
        return "vuln"
    if low in {"non-vuln", "non_vuln", "safe", "benign"}:
        return "non-vuln"
    return "non-vuln"


def _extract_json_object(text: str) -> Dict[str, Any]:
    text = text.strip()
    if text.startswith("{") and text.endswith("}"):
        return json.loads(text)
    match = re.search(r"\{[\s\S]*\}", text)
    if not match:
        raise ValueError("model output does not contain JSON object")
    return json.loads(match.group(0))


def _heuristic_verdict(code_text: str) -> Tuple[str, List[str], List[str], str]:
    low = code_text.lower()
    has_auth_keyword = any(
        x in low
        for x in [
            "isadmin",
            "authorize",
            "permission",
            "forbidden",
            "unauthorized",
            "currentusername",
            "session",
            "jwt",
            "claims",
        ]
    )
    has_sensitive_action = any(
        x in low
        for x in [
            "findallusers",
            "save(",
            "update(",
            "delete(",
            "setrole",
            "setadmin",
            "profile/{userid}",
            "@pathvariable",
            "resetvotes",
        ]
    )
    if has_sensitive_action and not has_auth_keyword:
        return (
            "vuln",
            ["存在敏感动作但未观察到可靠授权校验"],
            ["缺少角色/对象所有权校验"],
            "尝试替换资源ID或提交越权字段后观察返回差异",
        )
    if "userid" in low and "authuserid" in low and "equals" in low:
        return (
            "non-vuln",
            ["观察到 userId 与 authUserId 一致性校验"],
            [],
            "构造他人userId应被拒绝",
        )
    return (
        "non-vuln",
        ["未检测到明显越权特征"],
        [],
        "尝试无效token和跨用户参数验证边界",
    )


def _build_prompt(entry_symbol: str, snippets: List[Dict[str, Any]]) -> str:
    snippet_text = "\n\n".join(
        [
            f"[{idx + 1}] file={s.get('file','')}, symbol={s.get('symbol','')}\n{s.get('snippet','')}"
            for idx, s in enumerate(snippets)
        ]
    )
    merged = "\n\n".join(str(s.get("snippet", "")) for s in snippets).lower()
    auth_markers = [
        k
        for k in [
            "authorize",
            "permission",
            "preauthorize",
            "securitycontextholder",
            "rbac",
            "currentusername",
            "forbidden",
            "jwt",
            "claims",
            "session",
        ]
        if k in merged
    ]
    variable_candidates = re.findall(
        r"\b([A-Za-z_]\w*(?:user|userid|owner|resource|resourceid|authuser)\w*)\b",
        "\n\n".join(str(s.get("snippet", "")) for s in snippets),
        flags=re.IGNORECASE,
    )
    context_lines = []
    if auth_markers:
        context_lines.append(f"检测到的潜在鉴权关键词: {sorted(set(auth_markers))[:16]}")
    if variable_candidates:
        context_lines.append(f"重点关注变量: {sorted(set(variable_candidates))[:24]}")
    context_str = "\n".join(context_lines) if context_lines else "无"
    fallback_prompt = f"""你是一个拥有10年经验的应用安全专家，精通代码审计，特别是 IDOR (Insecure Direct Object Reference) 和 BAC (Broken Access Control) 漏洞。

你的任务是分析给定的 Java 代码片段，判断入口函数是否存在越权风险。

### 分析步骤 (请在内心执行，不要输出到 JSON)
1. 识别资源：代码操作了什么敏感资源（如 User, File, Order）？
2. 识别入口：攻击者能控制哪些参数（如 @RequestParam userId, @PathVariable id）？
3. 寻找鉴权：代码中是否有“当前登录用户 == 资源所有者”检查，或 @PreAuthorize("hasRole('ADMIN')")？
4. 判定逻辑：
   - 资源 ID 可控，且没有所有权检查 -> high + vuln
   - 有校验但仅校验登录态，未校验角色/对象归属 -> medium + vuln
   - 有完整的所有权校验或框架级授权拦截 -> low + non-vuln

### 严格约束
- 只输出一个合法 JSON 对象，不要任何额外文本。
- 拒绝套话：不要写“缺乏安全检查”，必须指出具体变量名或检查点。
- 证据必须具体：auth_evidence 中必须给出可定位的代码片段（变量、调用或判断表达式）。
- 排除误报：若出现 @CurrentUsername 且资源绑定当前用户，或出现明确管理员校验并拒绝未授权访问，优先判 non-vuln。

### 上下文信息
入口符号: {entry_symbol}
{context_str}

### 待审计代码
{snippet_text}

### 输出格式
{{
  "verdict": "vuln" | "non-vuln",
  "risk_level": "high" | "medium" | "low",
  "auth_evidence": ["发现的代码证据1", "发现的代码证据2"],
  "missing_checks": ["缺失的具体检查逻辑"],
  "poc_payload": "HTTP请求样例",
  "rationale": "必须包含：1) 可控入口参数；2) 缺失或已存在的关键校验；3) 潜在后果。"
}}"""
    return render_prompt(
        "analysis_vuln_detection",
        {
            "entry_symbol": entry_symbol,
            "context_str": context_str,
            "snippet_text": snippet_text,
        },
        fallback=fallback_prompt,
    )


def analyze_sample(
    entry_symbol: str,
    snippets: List[Dict[str, Any]],
    client: LLMClient,
    model: str,
    temperature: float = 0.1,
) -> ScanResult:
    prompt = _build_prompt(entry_symbol=entry_symbol, snippets=snippets)
    raw_output = ""
    fallback_used = False
    try:
        resp = client.generate(model=model, prompt=prompt, temperature=temperature)
        raw_output = str(resp.get("response", ""))
        obj = _extract_json_object(raw_output)
        verdict = _normalize_label(str(obj.get("verdict", "non-vuln")))
        risk_level = str(obj.get("risk_level", "medium")).lower()
        if risk_level not in {"low", "medium", "high"}:
            risk_level = "medium"
        auth_evidence = [str(x) for x in obj.get("auth_evidence", [])][:8]
        missing_checks = [str(x) for x in obj.get("missing_checks", [])][:8]
        poc_payload = str(obj.get("poc_payload", ""))[:600]
        rationale = str(obj.get("rationale", ""))[:1000]
    except Exception:
        fallback_used = True
        merged_code = "\n\n".join([str(s.get("snippet", "")) for s in snippets])
        verdict, auth_evidence, missing_checks, poc_payload = _heuristic_verdict(merged_code)
        risk_level = "high" if verdict == "vuln" else "low"
        rationale = "模型调用失败，使用启发式规则完成初筛。"
    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "auth_evidence": auth_evidence,
        "missing_checks": missing_checks,
        "poc_payload": poc_payload,
        "rationale": rationale,
        "metrics": {
            "llm_calls": 1,
            "prompt_chars": len(prompt),
            "response_chars": len(raw_output),
        },
        "raw_output": raw_output,
        "fallback_used": fallback_used,
        "extra": {},
    }
