from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env."""

    DATABASE_URL: str = "postgresql+asyncpg://vigil:vigil_dev_pass@localhost:5432/vigilmesh"
    REDIS_URL: str = "redis://localhost:6379/0"
    ENV: str = "development"
    VAULT_MASTER_KEY_HEX: str = "0" * 64

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
