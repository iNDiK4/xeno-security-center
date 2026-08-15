from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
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
    GREENBONE_ENABLED: bool = False
    GREENBONE_SOCKET: str = "/run/greenbone/gvmd.sock"
    GREENBONE_USERNAME: str = "xeno-service"
    GREENBONE_PASSWORD: str = ""
    GREENBONE_CONFIG_ID: str = "daba56c8-73ec-11df-a475-002264764cea"
    GREENBONE_SCANNER_ID: str = "08b69003-5fc2-4037-a479-93b440211c73"
    GREENBONE_PORT_LIST_ID: str = "4a4717fe-57d2-11e1-9a26-406186ea4fc5"
    SESSION_TTL_HOURS: int = 12
    SESSION_COOKIE_SECURE: bool = True
    BOOTSTRAP_ADMIN_USERNAME: str = ""
    BOOTSTRAP_ADMIN_PASSWORD: str = ""
    SCAN_ARTIFACT_DIR: str = "/var/lib/xeno/artifacts"
    SCAN_ARTIFACT_RETENTION_DAYS: int = 30
    ZAP_API_URL: str = "http://127.0.0.1:8090"
    ZAP_API_KEY: str = ""
    NOTIFICATION_ALLOW_PRIVATE_WEBHOOKS: bool = False
    NOTIFICATION_MAX_ATTEMPTS: int = 5
    TELEGRAM_PROXY_URL: str = ""

settings = Settings()
