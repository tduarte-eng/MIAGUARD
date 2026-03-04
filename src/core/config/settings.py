import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    LANGFUSE_ENABLED: bool = os.getenv("LANGFUSE_ENABLED", "false").lower() == "true"
    LITELLM_API_KEY: str = os.getenv("LITELLM_API_KEY", "")
    LITELLM_API_BASE_URL: str = os.getenv("LITELLM_API_BASE_URL", "")
    LITELLM_API_VERSION: str = os.getenv("LITELLM_API_VERSION", "")
    LITELLM_MODEL_NAME: str = os.getenv("LITELLM_MODEL_NAME", "gpt-4")
    LITELLM_TIMEOUT_SECONDS: float = float(os.getenv("LITELLM_TIMEOUT_SECONDS", "15"))

settings = Settings()
