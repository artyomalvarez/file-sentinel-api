# AGENTS.md — File Sentinel API

Instrucciones operativas, arquitectura y reglas de seguridad para cualquier agente de IA o colaborador que trabaje en este repositorio.

---

## 1. Propósito del Proyecto
**File Sentinel API** es una API REST asíncrona (FastAPI + PostgreSQL) de diagnóstico y seguridad de archivos. Recibe archivos (`PDF`, `PNG`, `JPG/JPEG`, máx. 10 MB), calcula su hash **SHA-256** en streaming (solo en memoria), valida su tipo real mediante **magic bytes** y su coherencia con la extensión, verifica el hash contra una tabla `blocklist` y persiste únicamente los **metadatos de auditoría** en PostgreSQL.

Documentación de referencia:
- `docs/scope.md`: Alcance MVP, requisitos (`RF-*`, `RNF-*`), criterios de aceptación y decisiones (`A1`, `B3`, `C1`).
- `docs/api-contract.md`: Contrato REST (`POST /api/v1/scans`, `GET /api/v1/scans`).
- `docs/project-context.md`: Arquitectura DDD simplificada y principios OWASP Top 10.

---

## 2. Arquitectura y Separación de Capas (DDD Simplificado)
Respetar estrictamente las responsabilidades por capa:

```text
src/
├── main.py                      # Bootstrap FastAPI, CORS, Rate Limiter, middlewares y routers
├── core/
│   ├── config.py                # Variables de entorno (pydantic-settings)
│   ├── database.py              # Engine async SQLAlchemy 2.0, AsyncSessionLocal, get_db
│   └── limiter.py               # Instancia compartida de SlowAPI Limiter
└── modules/
    └── scans/
        ├── router.py            # Solo HTTP: validación de entrada, Depends, status codes, rate limit
        ├── schemas.py           # Contratos Pydantic v2 (entrada/salida)
        ├── service.py           # Lógica de negocio pura (streaming SHA-256, magic bytes, veredicto). Sin SQL ni HTTP.
        ├── repository.py        # Único punto de acceso a PostgreSQL (SQLAlchemy Async)
        └── models.py            # Modelos ORM (ScanRecord, Blocklist)
```

**Reglas de dependencias:**
- `router.py` → llama a `service.py` (nunca hace queries SQL directas ni lógica pesada).
- `service.py` → llama a `repository.py` (inyectado para facilitar pruebas unitarias y mocks).
- `repository.py` → solo interactúa con `AsyncSession` y `models.py`.

---

## 3. Reglas de Ciberseguridad (No Negociables)
1. **Cero persistencia de archivos en disco (Decisión C1 / OWASP A01):** Nunca guardar el contenido subido en el sistema de archivos. Procesar siempre en memoria por chunks.
2. **Lectura en streaming con corte estricto a 10 MB (OWASP A05):** No usar `await file.read()` sin límite. Leer en chunks (ej. 64 KB) acumulando el tamaño y actualizando `hashlib.sha256()`; si supera `10 * 1024 * 1024` bytes, abortar inmediatamente con `413 Content Too Large`.
3. **Validación doble de tipo de archivo (OWASP A04/A05):**
   - Detectar MIME real por magic bytes (`filetype.guess` sobre los primeros bytes).
   - Verificar que el MIME esté en `ALLOWED_MIMES` (`application/pdf`, `image/png`, `image/jpeg`).
   - Verificar que la extensión del `filename` coincida con el MIME detectado; si no coincide, marcar `status="suspicious"` con `reason="mime_mismatch"`.
4. **Sanitización de `filename`:** Guardar solo `Path(filename).name` (sin rutas como `../../etc/passwd`) y limitar longitud a 255 caracteres.
5. **Sin secretos en el código (OWASP A05):** Toda credencial o configuración sensible (`DATABASE_URL`, `ALLOWED_ORIGINS`) va en `.env` (ignorado en `.gitignore`) y se lee vía `src/core/config.py`.
6. **CORS seguro por entorno:** Permitir `*` solo en desarrollo local; en producción leer `ALLOWED_ORIGINS` desde variables de entorno.
7. **Contenedores endurecidos:** En `Dockerfile`, usar *multi-stage builds*, imagen slim/alpine, y ejecutar siempre con un usuario **no-root** (`USER appuser`).

---

## 4. Entorno Local y Comandos Clave
- **SO:** Ubuntu Linux con **Docker Desktop** (`docker-desktop.service`).
  - Si Docker no responde: `systemctl --user start docker-desktop`
- **PostgreSQL en Docker:** Contenedor `file_sentinel_db` expuesto en el puerto **`5433`** (el puerto `5432` está ocupado por `postgresql.service` local de Ubuntu).
  - URL local: `postgresql+asyncpg://sentinel_user:sentinel_password@localhost:5433/sentinel_db`
- **Entorno virtual:** `.venv/` en la raíz del proyecto.
- **Levantar API en desarrollo:**
  ```bash
  uvicorn src.main:app --reload --reload-dir src
  ```
  *(Usar siempre `--reload-dir src` para evitar que Uvicorn vigile `.venv/`).*
- **Migraciones Alembic:**
  ```bash
  alembic revision --autogenerate -m "descripcion"
  alembic upgrade head
  ```
- **Git:** `git push` requiere passphrase interactiva de SSH; los agentes deben preparar cambios/commits cuando se solicite, pero dejar `git push` al usuario.

---

## 5. Estándares de Calidad y Pruebas (Quality Gates)
Antes de considerar terminado un bloque o abrir un PR, deben pasar:
- **Pruebas unitarias e integración:** `pytest --cov=src --cov-report=term-missing` (objetivo: cobertura > 80%).
- **Linter / formato:** `ruff check src/ tests/`
- **Seguridad estática (SAST):** `bandit -r src/` (0 alertas Medium/High).
- **Auditoría de dependencias (SCA):** `pip-audit` (sin CVEs críticos/altos).
- **Verificación en BD:** Confirmar que `alembic upgrade head` aplica limpio sobre una base vacía.

---

## 6. Convenciones de Código y Commits
- Python 3 con tipado moderno (`list[str]`, `str | None`, `UUID`).
- Commits estilo Conventional Commits: `feat(...)`, `fix(...)`, `refactor(...)`, `test(...)`, `ci(...)`, `docs(...)`.
- Explicar decisiones de seguridad pensando en defensa de portafolio y entrevistas técnicas.
