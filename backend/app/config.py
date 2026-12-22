from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Antigravity Intelligence & Outreach Platform"
    environment: str = "development"
    api_prefix: str = "/api/v1"

    # Database
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/intel_outreach"

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # Cryptography & Auth
    jwt_secret_key: str = "dev-jwt-secret-change-in-production-32bytes"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 120
    master_kek_b64: str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # 32-byte base64 key
    mcp_context_hmac_secret: str = "dev-mcp-hmac-secret-change-in-production"
    hitl_approval_hmac_secret: str = "dev-hitl-approval-secret-change-in-production"

    # Multi-LLM Gateway
    llm_frontier_model: str = "gpt-4o-mini"
    llm_fast_model: str = "ollama/llama3.2"
    ollama_base_url: str = "http://localhost:11434"
    openai_api_key: str = ""
    zero_data_retention_mode: bool = True
    llm_daily_budget_usd: float = 50.0

    # CORS
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3555,http://127.0.0.1:3555"

    # Outreach Dispatch
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_sender: str = "compliance-outreach@example.com"
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False
    sendgrid_api_key: str = ""
    resend_api_key: str = ""
    n8n_dispatch_webhook_url: str = ""
    n8n_webhook_secret: str = "dev-n8n-webhook-secret-change-in-prod"

    # External Free-Tier B2B / LinkedIn Enrichment APIs & Monthly Quota Control
    apollo_api_key: str = ""
    pdl_api_key: str = ""
    hunter_api_key: str = ""
    enrichment_subscription_tier: str = "FREE"  # FREE | PAID
    pdl_monthly_free_limit: int = 100
    apollo_monthly_free_limit: int = 75
    hunter_monthly_free_limit: int = 50
    enrichment_paid_monthly_limit: int = 0  # 0 = unlimited / vendor-billed in PAID mode


@lru_cache
def get_settings() -> Settings:
    return Settings()
