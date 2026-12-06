# Defensa Técnica del Proyecto (Guion de Entrevista — 3 Minutos)

Guía práctica para presentar **File Sentinel API** en entrevistas de Backend / AppSec defendiendo decisiones reales de arquitectura y seguridad.

---

## 1. Pitch de 3 Minutos (Estructura: Problema → Arquitectura → Seguridad → DevSecOps)

### Minuto 0:00 – 0:45 | Qué resuelve y arquitectura
> "Construí **File Sentinel API**, un servicio backend asíncrono en **FastAPI y PostgreSQL** pensado como primera barrera de seguridad para la recepción de archivos antes de enviarlos a un almacenamiento definitivo o a un motor antivirus pesado.
>
> Estructuré el proyecto siguiendo una arquitectura por capas tipo DDD simplificado: `router.py` solo maneja HTTP y códigos de estado; `service.py` concentra la lógica pura de inspección sin acoplarse a SQL ni a FastAPI; y `repository.py` encapsula todas las consultas asíncronas con SQLAlchemy 2.0 y Alembic. Eso me permitió probar toda la lógica de negocio aislada en segundos y alcanzar ~96 % de cobertura total."

### Minuto 0:45 – 1:45 | Decisiones de ciberseguridad (el diferencial)
> "Diseñé el flujo bajo **defensa en profundidad** alineada a OWASP Top 10:
> 1. **Límite estricto antes y durante la lectura:** Implementé un middleware ASGI propio (`MaxBodySizeMiddleware`) que corta solicitudes mayores al límite por `Content-Length` y también en streams *chunked* antes de que Starlette parsee el multipart, complementado con lectura en chunks de 64 KB dentro de `ScanService` para calcular el SHA-256 en memoria sin agotar RAM ni persistir archivos del usuario en disco.
> 2. **Validación doble de tipo:** No confío en la extensión ni en el `Content-Type` HTTP porque el atacante los falsifica. Inspecciono los *magic bytes* con `filetype`, verifico que estén en allowlist (`PDF`, `PNG`, `JPEG`) y valido que coincidan con la extensión declarada, además de sanitizar el `filename` contra *Path Traversal*.
> 3. **Blocklist y principio de mínimo privilegio:** Contrasto el SHA-256 contra la tabla `blocklist` (probada con la firma estándar EICAR), protejo el historial `GET /api/v1/scans` con `X-API-Key` validada con `secrets.compare_digest` en modo *fail-closed*, restringí CORS por variables de entorno y emito logs de auditoría en JSON por cada escaneo."

### Minuto 1:45 – 3:00 | Contenedores, DevSecOps y madurez técnica (trade-offs)
> "Empaqueté la aplicación con un **Dockerfile multi-stage** sobre `python:3.14-slim` separando dependencias de producción y desarrollo, corriendo como usuario no-root (`appuser`), sistema de archivos `read_only`, `tmpfs` en `/tmp` y `cap_drop: ALL`. En GitHub Actions automaticé tres gates antes de permitir un merge: linter (`ruff`), SAST (`bandit`), SCA (`pip-audit`), migraciones limpias con Alembic y tests reales contra PostgreSQL 15, más escaneo de la imagen con **Trivy** y actualizaciones con **Dependabot**.
>
> También documento explícitamente las limitaciones del MVP: `clean` significa que pasó el filtro preliminar y no está en la blocklist —no certifica ausencia de malware desconocido sin un motor como ClamAV o YARA— y para escalar horizontalmente movería el almacenamiento en memoria de SlowAPI a **Redis** y reemplazaría la API Key única por JWT/OIDC."

---

## 2. Preguntas Difíciles de Entrevistador (y cómo responderlas)

### P1: *"¿Por qué tu middleware HTTP deja pasar un margen de 512 KB sobre los 10 MB?"*
- **Respuesta:** Porque en `multipart/form-data` la petición incluye boundaries y cabeceras del formulario además del archivo binario. El `MaxBodySizeMiddleware` corta el tráfico abusivo en la frontera ASGI (10 MB + 512 KB), y luego `ScanService.scan_file` mide exactamente los bytes reales del archivo en streaming y aborta con `413` si pasa de `10 * 1024 * 1024` bytes.

### P2: *"¿Por qué usaste `secrets.compare_digest` en lugar de `==` para la API Key?"*
- **Respuesta:** La comparación estándar `==` corta en el primer carácter distinto, lo que expone a ataques de temporización (*timing attacks*). `secrets.compare_digest` evalúa en tiempo constante y además configuré la dependencia como *fail-closed*: si `ADMIN_API_KEY` está vacía en el entorno, rechaza cualquier petición con `401`.

### P3: *"Si un atacante sube un PDF válido con JavaScript malicioso embebido, ¿tu API lo detecta?"*
- **Respuesta (honesta):** No, y es clave aclararlo. Mi API verifica identidad del formato (*magic bytes* + extensión) y firmas SHA-256 conocidas en `blocklist`. Un PDF válido con un payload interno daría `clean` en este filtro preliminar; por eso el contrato documenta qué garantiza `clean` y en una v2 integraría inspección profunda con **ClamAV**, **YARA** o desarmado/reconstrucción (CDR).

### P4: *"¿Qué pasaría si despliegas 3 réplicas de esta API detrás de un balanceador?"*
- **Respuesta:** El *rate limiter* de `SlowAPI` actualmente guarda los contadores en memoria local del proceso, así que cada réplica contaría por separado (`5/min` × 3 = `15/min`). En producción conectaría `SlowAPI` a un **Redis** compartido.
