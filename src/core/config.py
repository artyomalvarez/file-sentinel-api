from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    DATABASE_URL: str
    ADMIN_API_KEY: str = ""
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:8000"
    DB_ECHO: bool = False
    MAX_UPLOAD_BYTES: int = 10 * 1024 * 1024  # 10 MB
    # Margen de 512 KB para cabeceras/boundaries multipart en la capa HTTP
    MAX_REQUEST_BODY_BYTES: int = 10 * 1024 * 1024 + 512 * 1024

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]


settings = Settings()
