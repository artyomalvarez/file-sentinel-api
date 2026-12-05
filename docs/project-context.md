# Contexto y Arquitectura del Proyecto (File Sentinel API)

## 1. ¿Qué es este proyecto?
Una API REST asíncrona de diagnóstico y seguridad de archivos. Recibe un archivo (`PDF`, `PNG`, `JPG/JPEG` hasta 10 MB), calcula su hash SHA-256 en streaming, valida su tipo real por magic bytes y coherencia con la extensión, lo contrasta contra una `blocklist` en PostgreSQL y persiste únicamente metadatos de auditoría con veredicto `clean` o `suspicious`.

## 2. Stack Tecnológico
- **Lenguaje:** Python 3.14
- **Framework:** FastAPI (Asíncrono) + SlowAPI (Rate Limiting)
- **Base de Datos:** PostgreSQL 15 (`postgres:15-alpine` en Docker)
- **ORM y Migraciones:** SQLAlchemy 2.0 (Async + `asyncpg`) y Alembic
- **Contenedores y CI/CD:** Docker multi-stage no-root + Docker Compose endurecido + GitHub Actions (`ruff`, `bandit`, `pip-audit`, `pytest`, `Trivy`) + Dependabot

## 3. Arquitectura: Domain-Driven Design (DDD) Simplificado
El código está organizado por capas con separación estricta de responsabilidades:

- `src/main.py`: Bootstrap de FastAPI, `MaxBodySizeMiddleware`, CORS restringido por entorno, registro de `SlowAPI` y montaje de routers.
- `src/core/`: Infraestructura transversal.
  - `config.py`: Lectura tipada de variables de entorno con `pydantic-settings`.
  - `database.py`: Engine asíncrono de SQLAlchemy (`DB_ECHO=False` por defecto), `AsyncSessionLocal` y `get_db`.
  - `limiter.py`: Instancia compartida de `Limiter` por IP.
  - `security.py`: Autenticación administrativa por `X-API-Key` (`secrets.compare_digest`, *fail-closed*) y `MaxBodySizeMiddleware` en capa ASGI.
- `src/modules/scans/`: Dominio de análisis de archivos.
  - `router.py`: Solo capa HTTP (`Depends`, códigos `200`/`401`/`413`/`422`/`429`, rate limit).
  - `schemas.py`: Contratos Pydantic v2 de entrada/salida.
  - `service.py`: Lógica de negocio pura (streaming en chunks de 64 KB, corte estricto a 10 MB, rechazo de archivos vacíos, SHA-256 real, magic bytes vs extensión, sanitización de nombre, logging JSON de auditoría). Sin HTTP ni SQL directo.
  - `repository.py`: Único punto de acceso a PostgreSQL (`AsyncSession`).
  - `models.py`: Modelos ORM `ScanRecord` y `Blocklist`.

## 4. Principios de Ciberseguridad Aplicados (OWASP Top 10)
1. **A01 — Broken Access Control:** Historial (`GET /api/v1/scans`) protegido con `X-API-Key` (*fail-closed*), sanitización de `filename` contra *Path Traversal* y cero persistencia de archivos subidos en disco.
2. **A03 — Injection:** Consultas parametrizadas con SQLAlchemy 2.0 ORM (sin concatenación de SQL).
3. **A04 — Insecure Design:** Validación real de tipo por magic bytes + coherencia con extensión y *rate limiting* (`5/minute`) en uploads.
4. **A05 — Security Misconfiguration:** `MaxBodySizeMiddleware` antes de parsear multipart, CORS restringido por `ALLOWED_ORIGINS`, secretos fuera de Git (`.env`), `DB_ECHO=False`, contenedor `appuser` no-root con `read_only: true` y `cap_drop: ALL`.
5. **A06 — Vulnerable & Outdated Components:** Auditoría continua con `pip-audit`, Trivy y Dependabot.
6. **A09 — Security Logging & Monitoring Failures:** Logs estructurados JSON por cada escaneo (`scan_id`, `sha256`, `status`, `duration_ms`).
