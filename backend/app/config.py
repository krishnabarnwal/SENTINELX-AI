from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    local_auth_token: str = ""
    environment: str = "development"

    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db_name: str = "sentinelx_ai"

    authorized_targets: str = "127.0.0.1,localhost,192.168.56.0/24,10.10.0.0/24"
    nmap_binary_path: str = "nmap"
    scan_timeout_seconds: int = 180
    max_concurrent_scans: int = 2

    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.1-flash-lite"
    nvd_api_key: str = ""

    data_dir: Path = Path(__file__).resolve().parent.parent / "data"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def default_authorized_target_list(self) -> list[str]:
        return [t.strip() for t in self.authorized_targets.split(",") if t.strip()]


settings = Settings()
