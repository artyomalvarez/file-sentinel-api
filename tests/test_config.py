from src.core.config import Settings, normalize_async_database_url


def test_normalize_neon_url_translates_scheme_and_sslmode():
    raw = (
        "postgresql://user:pass@ep-cool-123.us-east-2.aws.neon.tech/"
        "neondb?sslmode=require&channel_binding=require"
    )
    normalized = normalize_async_database_url(raw)

    assert normalized == (
        "postgresql+asyncpg://user:pass@ep-cool-123.us-east-2.aws.neon.tech/"
        "neondb?ssl=require"
    )


def test_normalize_postgres_legacy_scheme():
    raw = "postgres://user:pass@host.example:5432/sentinel_db?sslmode=verify-full"
    normalized = normalize_async_database_url(raw)

    assert normalized == (
        "postgresql+asyncpg://user:pass@host.example:5432/sentinel_db?ssl=verify-full"
    )


def test_normalize_local_asyncpg_url_stays_unchanged():
    raw = "postgresql+asyncpg://sentinel_user:sentinel_password@localhost:5433/sentinel_db"
    assert normalize_async_database_url(raw) == raw


def test_settings_allowed_origins_list():
    cfg = Settings(
        DATABASE_URL="postgresql://u:p@localhost:5433/db",
        ALLOWED_ORIGINS=" https://app.example.com , http://localhost:3000 ",
    )
    assert cfg.allowed_origins_list == ["https://app.example.com", "http://localhost:3000"]
    assert cfg.async_database_url == "postgresql+asyncpg://u:p@localhost:5433/db"
