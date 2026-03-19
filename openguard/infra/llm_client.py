import json
import socket
import time
from dataclasses import dataclass
from typing import Any, Dict
from urllib import error, request


class LLMClient:
    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        raise NotImplementedError

    def safe_generate_json(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        response = self.generate(model=model, prompt=prompt, temperature=temperature)
        raw = str(response.get("response", ""))
        try:
            payload = json.loads(raw)
            if isinstance(payload, dict):
                return payload
            return {"error": "json is not object", "raw_output": raw}
        except Exception as exc:
            return {"error": str(exc), "raw_output": raw}


def _should_retry_exception(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionError, socket.timeout)):
        return True
    if isinstance(exc, error.HTTPError):
        return int(getattr(exc, "code", 0)) in {408, 409, 425, 429, 500, 502, 503, 504}
    if isinstance(exc, error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout, OSError)):
            return True
        return True
    if isinstance(exc, OSError):
        return True
    return False


@dataclass
class OllamaClient(LLMClient):
    base_url: str = "http://127.0.0.1:11434"
    timeout_seconds: int = 300
    max_retries: int = 5
    retry_backoff_seconds: float = 0.8

    def _candidate_models(self, model: str) -> list[str]:
        cands = [model]
        if "-" in model:
            cands.append(model.replace("-", ":", 1))
        if ":" in model:
            cands.append(model.replace(":", "-", 1))
        seen = []
        for c in cands:
            if c not in seen:
                seen.append(c)
        return seen

    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        print(".", end="", flush=True)  # Visual feedback
        last_error: Exception | None = None
        retries = max(1, int(self.max_retries))
        backoff = max(0.0, float(self.retry_backoff_seconds))
        for name in self._candidate_models(model):
            for attempt in range(retries):
                try:
                    body = {
                        "model": name,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": temperature},
                    }
                    data = json.dumps(body).encode("utf-8")
                    req = request.Request(
                        url=f"{self.base_url.rstrip('/')}/api/generate",
                        data=data,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with request.urlopen(req, timeout=self.timeout_seconds) as resp:
                        raw = resp.read().decode("utf-8")
                    return json.loads(raw)
                except Exception as e:
                    last_error = e
                    if attempt < retries - 1 and _should_retry_exception(e):
                        if backoff > 0:
                            time.sleep(backoff * (attempt + 1))
                        continue
                    break
        if last_error is None:
            raise RuntimeError("ollama call failed")
        raise last_error


@dataclass
class OpenAICompatibleClient(LLMClient):
    api_key: str
    base_url: str = "https://api.openai.com/v1"
    timeout_seconds: int = 300
    max_retries: int = 5
    retry_backoff_seconds: float = 0.8

    def generate(self, model: str, prompt: str, temperature: float = 0.1) -> Dict[str, Any]:
        print(".", end="", flush=True)  # Visual feedback
        last_error: Exception | None = None
        retries = max(1, int(self.max_retries))
        backoff = max(0.0, float(self.retry_backoff_seconds))
        for attempt in range(retries):
            try:
                body = {
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": temperature,
                }
                data = json.dumps(body).encode("utf-8")
                
                # Construct headers
                headers = {"Content-Type": "application/json"}
                if self.api_key:
                    headers["Authorization"] = f"Bearer {self.api_key}"
                    
                req = request.Request(
                    url=f"{self.base_url.rstrip('/')}/chat/completions",
                    data=data,
                    headers=headers,
                    method="POST",
                )
                with request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    raw = resp.read().decode("utf-8")
                response_payload = json.loads(raw)
                # print(f"DEBUG raw response: {response_payload}")
                text = ""
                choices = response_payload.get("choices", [])
                if choices:
                    message = choices[0].get("message", {})
                    text = str(message.get("content", ""))
                return {"content": text, "raw_payload": response_payload}
            except Exception as e:
                last_error = e
                if attempt < retries - 1 and _should_retry_exception(e):
                    if backoff > 0:
                        time.sleep(backoff * (attempt + 1))
                    continue
                break
        if last_error is None:
            raise RuntimeError("API call failed")
        raise last_error


def build_client(
    provider: str,
    base_url: str,
    api_key: str,
    timeout_seconds: int = 900,
    max_retries: int = 5,
    retry_backoff_seconds: float = 0.8,
) -> LLMClient:
    normalized = provider.strip().lower()
    if normalized == "ollama":
        # 如果是 Ollama 且用户没有设置 base_url，提供默认值
        actual_url = base_url if base_url and "api.openai.com" not in base_url else "http://127.0.0.1:11434"
        return OllamaClient(
            base_url=actual_url,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_backoff_seconds=retry_backoff_seconds,
        )
    
    # 任何其他 provider（openai, deepseek, qwen, moonshot, zhipu, etc.）
    # 都使用统一的 OpenAI 兼容接口
    return OpenAICompatibleClient(
        api_key=api_key,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
    )
