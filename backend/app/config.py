from pydantic_settings import BaseSettings
from typing import List


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://xeno:xenosecure@localhost:5432/xeno"
    REDIS_URL: str = "redis://localhost:6379/0"
    AI_API_BASE_URL: str = "https://api.openai.com/v1"
    AI_API_KEY: str = ""
    AI_MODEL: str = "gpt-4o-mini"
    NVD_API_KEY: str = ""
    ALLOWED_CIDRS: List[str] = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
    JWT_SECRET: str = "change-this-to-random-string"
    CREDENTIAL_ENCRYPTION_KEY: str = ""
    EXTERNAL_SCAN_ENABLED: bool = False
    DISCOVERY_CIDRS: List[str] = ["192.168.3.0/24"]

    class Config:
        env_file = ".env"


settings = Settings()
