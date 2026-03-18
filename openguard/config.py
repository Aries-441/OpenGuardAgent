import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # LLM Settings
    provider: str = "openai"  # ollama, openai, deepseek, qwen, moonshot, etc.
    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    timeout_seconds: int = 300
    llm_max_retries: int = 5
    llm_retry_backoff_seconds: float = 0.8
    default_model: str = "gpt-4o-mini"
    
    # Agent Settings
    tool_budget: int = 40
    max_rounds: int = 40
    tool_timeout_ms: int = 15000
    
    class Config:
        env_prefix = "OPENGUARD_"
        env_file = ".env"
        extra = "ignore"

settings = Settings()
