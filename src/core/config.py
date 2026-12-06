from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


def normalize_async_database_url(raw_url: str) -> str:
    """
    Normaliza URLs de PostgreSQL gestionados (ej. Neon, Render, Supabase) para SQLAlchemy + asyncpg:
    - Convierte 'postgres://' o 'postgresql://' en 'postgresql+asyncpg://'.
    - Traduce 'sslmode=...' a 'ssl=...' y elimina 'channel_binding' (no soportados por asyncpg).
    """
    url = make_url(raw_url)
    if url.drivername in {"postgresql", "postgres"}:
        url = url.set(drivername="postgresql+asyncpg")

    query = dict(url.query)
    sslmode = query.pop("sslmode", None)
    query.pop("channel_binding", None)
    if sslmode and sslmode != "disable" and "ssl" not in query:
        query["ssl"] = "require" if sslmode == "require" else sslmode

    return url.set(query=query).render_as_string(hide_password=False)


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
    def async_database_url(self) -> str:
        return normalize_async_database_url(self.DATABASE_URL)

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]


settings = Settings()
