# File Sentinel API

[![CI/CD & DevSecOps](https://github.com/artyomalvarez/file-sentinel-api/actions/workflows/ci-devsecops.yml/badge.svg?branch=dev)](https://github.com/artyomalvarez/file-sentinel-api/actions/workflows/ci-devsecops.yml)
![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Async-009688?logo=fastapi&logoColor=white)
![PostgreSQL 15](https://img.shields.io/badge/PostgreSQL-15-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Multi--Stage-2496ED?logo=docker&logoColor=white)

API REST asíncrona de diagnóstico preliminar y auditoría de seguridad de archivos construida con **FastAPI**, **PostgreSQL**, **SQLAlchemy 2.0 Async**, **Alembic** y controles alineados a **OWASP Top 10**.

Recibe archivos (`PDF`, `PNG`, `JPG/JPEG`, máx. 10 MB), calcula su hash **SHA-256 en streaming**, valida el tipo real por **magic bytes** y coherencia con la extensión, contrasta el hash contra una **blocklist** en PostgreSQL y persiste únicamente metadatos de auditoría sin almacenar el contenido del archivo en disco.

> **Alcance del veredicto `clean`:** Indica que el archivo superó los controles implementados (magic bytes, extensión y `blocklist`). **No certifica** ausencia de malware desconocido o exploits embebidos sin un motor antivirus adicional (ej. ClamAV/YARA).

---

## Arquitectura y Flujo de Seguridad

### Pipeline Defensivo de Escaneo (`POST /api/v1/scans`)

```mermaid
flowchart TD
    A["Cliente HTTP (multipart/form-data)"] --> B["CORSMiddleware (ALLOWED_ORIGINS)"]
    B --> C["MaxBodySizeMiddleware ASGI (Content-Length y chunks)"]
    C -- "Excede limite HTTP" --> C1["413 Content Too Large"]
    C -- "Dentro del limite" --> D["SlowAPI Rate Limiter (5/minute por IP)"]
    D -- "Excede 5 req/min" --> D1["429 Too Many Requests"]
    D --> E["ScanService.scan_file (chunks de 64 KB en memoria)"]
    E -- "0 bytes" --> E1["422 Unprocessable Content"]
    E -- "Supera 10 MB" --> E2["413 Content Too Large"]
    E --> F["SHA-256 real + sanitize_filename + Magic Bytes vs Extension"]
    F --> G["ScanRepository.check_blocklist en PostgreSQL"]
    G --> H["Veredicto (clean o suspicious) + Log JSON de auditoria"]
    H --> I["ScanRepository.create_scan_record (solo metadatos)"]
```

### Arquitectura Modular (DDD Simplificado)

```mermaid
flowchart LR
    subgraph HTTP["Capa HTTP & Seguridad"]
        M["src/main.py"] --> SEC["src/core/security.py"]
        M --> LIM["src/core/limiter.py"]
        M --> R["src/modules/scans/router.py"]
    end

    subgraph APP["Capa de Aplicacion y Dominio"]
        R --> SC["src/modules/scans/schemas.py"]
        R --> SV["src/modules/scans/service.py"]
    end

    subgraph DATA["Capa de Persistencia"]
        SV --> RP["src/modules/scans/repository.py"]
        RP --> MD["src/modules/scans/models.py"]
        RP --> DB["src/core/database.py"]
        DB --> PG[("PostgreSQL 15")]
    end
```

---

## Controles OWASP Top 10 Implementados

| Riesgo OWASP | Control implementado | Evidencia en código y pruebas |
| :--- | :--- | :--- |
| **A01 — Broken Access Control** | Historial (`GET /api/v1/scans`) protegido con `X-API-Key` *fail-closed* y comparación en tiempo constante (`secrets.compare_digest`). Sanitización de `filename` contra *Path Traversal*. | [`security.py`](src/core/security.py), [`service.py`](src/modules/scans/service.py), [`test_scans_api.py`](tests/test_scans_api.py) |
| **A03 — Injection** | Consultas parametrizadas mediante SQLAlchemy 2.0 ORM sin SQL concatenado. | [`repository.py`](src/modules/scans/repository.py), [`test_repository_integration.py`](tests/test_repository_integration.py) |
| **A04 — Insecure Design** | Validación doble por *magic bytes* (`filetype.guess`) + coherencia con extensión; *rate limiting* (`5/minute`) en uploads. | [`service.py`](src/modules/scans/service.py), [`router.py`](src/modules/scans/router.py), [`test_scan_service.py`](tests/test_scan_service.py) |
| **A05 — Security Misconfiguration** | `MaxBodySizeMiddleware` antes de parsear multipart (cubre `Content-Length` y *chunked*), CORS restringido por `ALLOWED_ORIGINS`, `DB_ECHO=False`, contenedor multi-stage no-root (`appuser`), `read_only: true`, `cap_drop: ALL`. | [`security.py`](src/core/security.py), [`main.py`](src/main.py), [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml) |
| **A06 — Vulnerable Components** | Pipeline CI/CD con `bandit` (SAST), `pip-audit` (SCA), `Trivy` (CVEs en imagen Docker) y `Dependabot` semanal. | [`ci-devsecops.yml`](.github/workflows/ci-devsecops.yml), [`dependabot.yml`](.github/dependabot.yml) |
| **A09 — Security Logging Failures** | Eventos JSON estructurados (`file_scanned`) con `scan_id`, `sha256`, `status` y `duration_ms`. | [`service.py`](src/modules/scans/service.py), [`test_scan_service.py`](tests/test_scan_service.py) |

---

## Inicio Rápido con Docker Compose (Recomendado)

### 1. Clonar y configurar variables de entorno
```bash
git clone git@github.com:artyomalvarez/file-sentinel-api.git
cd file-sentinel-api
cp .env.example .env
```
Edita `.env` con credenciales propias antes de iniciar:
```env
POSTGRES_USER=sentinel_user
POSTGRES_PASSWORD=cambia_esta_password
POSTGRES_DB=sentinel_db
DATABASE_URL=postgresql+asyncpg://sentinel_user:cambia_esta_password@localhost:5433/sentinel_db
DB_ECHO=false
ADMIN_API_KEY=cambia_esta_api_key
ALLOWED_ORIGINS=http://localhost:3000,http://127.0.0.1:8000
```

### 2. Levantar API + PostgreSQL 15
```bash
docker compose up -d --build
```
Esto levanta `file_sentinel_db`, ejecuta automáticamente `alembic upgrade head` y expone la API en `http://127.0.0.1:8000` (Swagger UI en `/docs`).

### 3. Cargar hash de prueba EICAR en la `blocklist`
```bash
docker exec file_sentinel_api python scripts/seed_blocklist.py
```

---

## Uso de la API

### Subir y analizar un archivo (`POST /api/v1/scans`)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/scans \
  -F "file=@documento.pdf"
```
Respuesta ejemplo (`200 OK`):
```json
{
  "scan_id": "a8ddd67c-506a-4521-b866-ad2b0049d7f0",
  "filename": "documento.pdf",
  "sha256_hash": "a580a4a92ef8d5c28ba07d43410bd8bdd0ea470461593dc7e5fbb354174098b9",
  "size_bytes": 35,
  "detected_mime": "application/pdf",
  "status": "clean",
  "reasons": [],
  "scanned_at": "2026-12-05T23:35:33.844513Z"
}
```
> Prueba negativa: si subes un archivo de texto plano o el string estándar **EICAR** renombrado a `.pdf`, la API responderá `status: "suspicious"` con `reasons: ["mime_mismatch"]` o `["mime_mismatch", "hash_in_blocklist"]`.

### Consultar historial protegido (`GET /api/v1/scans`)
```bash
curl -H "X-API-Key: cambia_esta_api_key" \
  "http://127.0.0.1:8000/api/v1/scans?page=1&size=20"
```
Sin la cabecera `X-API-Key` válida devuelve `401 Unauthorized`.

---

## Desarrollo Local y Quality Gates

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Ejecutar los mismos controles que el pipeline de GitHub Actions:
```bash
# Linter
ruff check src/ tests/

# SAST (análisis estático de seguridad)
bandit -r src/

# SCA (auditoría de vulnerabilidades en dependencias de producción)
pip-audit -r requirements.txt

# Pruebas unitarias e integración (añade RUN_DB_TESTS=1 con PostgreSQL activo)
RUN_DB_TESTS=1 pytest --cov=src --cov-report=term-missing --cov-fail-under=80
```

---

## Documentación Técnica

- [`docs/deploy-free.md`](docs/deploy-free.md) — Despliegue gratuito (0 USD) en Render + Neon PostgreSQL.
- [`docs/scope.md`](docs/scope.md) — Alcance, requisitos (`RF-*`, `RNF-*`), deuda técnica asumida y registro de decisiones.
- [`docs/api-contract.md`](docs/api-contract.md) — Especificación REST de endpoints, códigos HTTP y esquemas.
- [`docs/project-context.md`](docs/project-context.md) — Arquitectura modular y controles OWASP.
- [`docs/interview-defense.md`](docs/interview-defense.md) — Guion de 3 minutos y respuestas técnicas para entrevistas.
- [`AGENTS.md`](AGENTS.md) — Reglas operativas, arquitectura y quality gates para colaboradores y agentes de IA.
