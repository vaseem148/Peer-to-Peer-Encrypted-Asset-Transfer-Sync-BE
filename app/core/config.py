"""Typed settings loaded from the environment (and `.env` in development)."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET = "dev-only-insecure-secret-change-me-0123456789"  # noqa: S105 - rejected in production
MB = 1024 * 1024


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", env_ignore_empty=True, extra="ignore"
    )

    env: Literal["development", "test", "production"] = "development"
    app_version: str = "1.0.0"

    # Database. When unset, development starts an embedded PostgreSQL (pgserver) in EMBEDDED_PG_DIR.
    database_url: str | None = None
    embedded_pg_dir: str = ".pgdata"
    db_pool_size: int = 10
    db_max_overflow: int = 10

    # Browser origins allowed for CORS and the WebSocket Origin check (comma separated).
    web_origin: str = "http://localhost:3010"

    jwt_secret: str = DEV_SECRET
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_days: int = 30
    refresh_reuse_grace_seconds: int = 30
    cookie_secure: bool = False
    ws_ticket_ttl_seconds: int = 30

    # Signs the head of the key log. Devices remember the key, so it has to stay the same.
    log_secret: str = DEV_SECRET

    # Argon2id cost (OWASP baseline: m=19 MiB, t=2, p=1).
    argon2_memory_kib: int = 19_456
    argon2_time_cost: int = 2

    # Rooms, where two devices meet. STUN tells a device its public address; a TURN server helps
    # behind strict firewalls. Without one the sealed relay of this server takes over.
    ice_servers: str = "stun:stun.l.google.com:19302"
    turn_url: str = ""
    turn_username: str = ""
    turn_password: str = ""
    room_ttl_seconds: int = 10 * 60
    room_max_seconds: int = 2 * 60 * 60
    relay_limit_bytes: int = 200 * MB

    vault_quota_bytes: int = 100 * MB
    demo_quota_bytes: int = 30 * MB
    demo_reset_hours: float = 12

    # Background work.
    run_jobs: bool = True
    scheduler_interval_seconds: float = 1.0
    worker_poll_seconds: float = 1.0
    seed_on_empty: bool = True

    rate_limit_enabled: bool = True
    log_level: str = "INFO"
    log_json: bool | None = Field(default=None, description="Defaults to JSON logs in production.")

    @model_validator(mode="after")
    def _check_production(self) -> "Settings":
        if self.env == "production":
            for name, value in (("JWT_SECRET", self.jwt_secret), ("LOG_SECRET", self.log_secret)):
                if value == DEV_SECRET or len(value) < 32:
                    raise ValueError(f"{name} must be set to a random value of 32+ characters")
            if not self.database_url:
                raise ValueError("DATABASE_URL is required in production")
        return self

    @property
    def allowed_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.web_origin.split(",") if o.strip()]

    @property
    def ice(self) -> list[dict[str, object]]:
        servers: list[dict[str, object]] = [
            {"urls": url.strip()} for url in self.ice_servers.split(",") if url.strip()
        ]
        if self.turn_url:
            servers.append(
                {
                    "urls": self.turn_url,
                    "username": self.turn_username,
                    "credential": self.turn_password,
                }
            )
        return servers

    @property
    def json_logs(self) -> bool:
        return self.log_json if self.log_json is not None else self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
