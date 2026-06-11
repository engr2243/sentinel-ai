from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    anthropic_api_key: str = ""
    sentinel_model: str = "claude-opus-4-8"
    sentinel_max_tokens: int = 8096
    github_token: str = ""
    github_repo: str = ""
    sandbox_timeout: int = 10
    sentinel_log_level: str = "INFO"

    @property
    def model(self) -> str:
        return self.sentinel_model

    @model.setter
    def model(self, value: str) -> None:
        self.sentinel_model = value

    @property
    def max_tokens(self) -> int:
        return self.sentinel_max_tokens
