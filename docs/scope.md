
# Scope — API de Diagnóstico y Seguridad de Archivos (MVP)



> Documento de alcance del MVP. Define qué entra, qué no, y cómo se
> verifica que el MVP está terminado. Cualquier funcionalidad no listada
> aquí se considera fuera de alcance y se pospone a versiones futuras.

**Versión:** 1.0
**Fecha:** 2026-11-06
**Stack decidido:** FastAPI (Python 3.12+) + PostgreSQL + Docker + Azure App Service

---

## 1. Pitch

API backend que recibe un archivo por HTTP, calcula su hash SHA-256, valida
su tipo real por magic bytes y devuelve un diagnóstico de seguridad
(`clean` / `suspicious`) con los motivos del veredicto, dejando un
registro de auditoría por cada análisis.

Está dirigida a equipos que necesitan un primer filtro automático de
archivos antes de integrar un antivirus comercial: el MVP prioriza
velocidad de análisis, trazabilidad y validación estricta por encima de
integraciones externas.

---

## 2. Actores

- **Cliente API:** cualquier sistema que envía archivos al endpoint `POST /api/v1/scans`.
- **Administrador del sistema:** consulta el historial de análisis (`GET /api/v1/scans`) autenticándose mediante cabecera `X-API-Key`.

---

## 3. Alcance del MVP (qué SÍ entra)

1. `POST /api/v1/scans` — recibe un archivo multipart y lo analiza.
2. Cálculo de SHA-256 en streaming durante la lectura del archivo.
3. Validación de tamaño: rechaza archivos > 10 MB con HTTP 413 antes de
   leer el cuerpo completo.
4. Validación de tipo real por **magic bytes** contra allowlist:
   `application/pdf`, `image/png`, `image/jpeg`.
5. Comparación del hash contra la tabla `blocklist` (B3).
6. Persistencia de un registro de auditoría por análisis en
   `scan_records` (solo metadatos, nunca el contenido del archivo — C1).
7. `GET /api/v1/scans` — historial paginado, ordenado por `scanned_at`
   descendente.
8. Respuesta JSON con `status` ∈ {`clean`, `suspicious`} y `reasons`.

**El contenido del archivo no se persiste.** El archivo se procesa en
memoria y se descarta tras el análisis (decisión C1). Solo se guardan
metadatos: nombre, hash, tamaño, MIME detectado, veredicto, motivos y
fecha.

---

## 4. Fuera del MVP (explícito)

Estas funcionalidades **no** forman parte del MVP y se documentan como
trabajo futuro:

- App móvil Flutter.
- Integración con VirusTotal, ClamAV o YARA.
- Autenticación JWT multi-usuario con roles (el MVP usa `X-API-Key` administrativa para el historial).
- Almacenamiento persistente del contenido del archivo.
- Rate limiting distribuido con Redis (el MVP implementa rate limiting por IP en memoria con `SlowAPI`).
- Interfaz gráfica web.
- Análisis de malware por firma o comportamiento.

---

## 5. Requisitos funcionales

| ID | Requisito |
|---|---|
| RF-01 | El sistema acepta archivos multipart de hasta 10 MB. |
| RF-02 | El sistema calcula el SHA-256 del archivo recibido. |
| RF-03 | El sistema determina el MIME real por magic bytes. |
| RF-04 | El sistema marca como `suspicious` cualquier archivo cuyo MIME real no esté en la allowlist o no coincida con la extensión declarada. |
| RF-05 | El sistema consulta la tabla `blocklist` por `sha256` y marca `suspicious` si hay coincidencia. |
| RF-06 | El sistema persiste un registro de auditoría por cada análisis. |
| RF-07 | El sistema expone el historial paginado, ordenado por `scanned_at` descendente. |
| RF-08 | La respuesta incluye `status` ∈ {`clean`, `suspicious`} y `reasons` (array, vacío si `clean`). |

### Reglas de veredicto (decisión B3)

Un archivo es `suspicious` si cumple **al menos una** de estas condiciones:

1. `mime_mismatch`: el MIME detectado por magic bytes no está en la
   allowlist **o** no coincide con la extensión del nombre del archivo.
2. `hash_in_blocklist`: el `sha256` del archivo existe en la tabla
   `blocklist`.

Si no cumple ninguna, `status = "clean"` y `reasons = []`.

La tabla `blocklist` se puebla manualmente con un script de seed
(`scripts/seed_blocklist.py`) usando hashes conocidos de archivos de
prueba. No hay endpoint para añadir hashes en el MVP.

---

## 6. Requisitos no funcionales

| ID | Requisito | Verificación |
|---|---|---|
| RNF-01 | Análisis de archivos ≤ 10 MB en < 2 s (p95) en local. | `pytest-benchmark` o medición manual en `service.py`. |
| RNF-02 | Archivos > 10 MB → HTTP 413 en < 1 s, sin leer el cuerpo completo. | Test de integración con `httpx`. |
| RNF-03 | El contenido del archivo no se persiste ni se escribe en disco. | Revisión de código + ausencia de `open(..., "wb")` en el servicio. |
| RNF-04 | Validación de tipo por magic bytes, no por extensión ni por `Content-Type`. | Test con archivo renombrado (`.pdf` que es ZIP). |
| RNF-05 | Todos los endpoints bajo el prefijo `/api/v1/`. | Revisión de rutas en `/docs`. |
| RNF-06 | Cada análisis emite un log estructurado con `scan_id`, `sha256`, `status` y `duration_ms`. | Inspección de logs en ejecución local. |

---

## 7. Casos de uso

| ID | Actor | Acción | Resultado esperado |
|---|---|---|---|
| CU-01 | Cliente API | Sube un PDF válido ≤ 10 MB a `POST /api/v1/scans`. | HTTP 200 con `status: "clean"`, `reasons: []`, `scan_id` y `scanned_at`. Se persiste el registro. |
| CU-02 | Cliente API | Sube un archivo con extensión `.pdf` cuyo contenido real es ZIP. | HTTP 200 con `status: "suspicious"`, `reasons: ["mime_mismatch"]`. Se persiste el registro. |
| CU-03 | Cliente API | Sube un archivo de 11 MB. | HTTP 413 en < 1 s, sin leer el cuerpo completo. No se persiste registro. |
| CU-04 | Cliente API | Sube un archivo cuyo SHA-256 está en `blocklist`. | HTTP 200 con `status: "suspicious"`, `reasons: ["hash_in_blocklist"]`. |
| CU-05 | Administrador | `GET /api/v1/scans?page=1&size=20`. | HTTP 200 con lista paginada ordenada por `scanned_at` desc. |
| CU-06 | Cliente API | Sube un archivo de 0 bytes. | HTTP 422 (validación de entrada). No se persiste registro. |

---

## 8. Criterios de aceptación medibles

| ID | Condición | Resultado esperado | Método |
|---|---|---|---|
| CA-01 | Archivo > 10 MB | HTTP 413 en < 1 s | Test de integración |
| CA-02 | Análisis de archivo ≤ 10 MB válido | JSON con `scan_id`, `filename`, `sha256_hash`, `size_bytes`, `detected_mime`, `status`, `reasons`, `scanned_at` | Validación con schema Pydantic en test |
| CA-03 | Archivo `.pdf` con magic bytes ZIP | `status: "suspicious"`, `reasons` contiene `"mime_mismatch"` | Test de integración |
| CA-04 | Hash presente en `blocklist` | `status: "suspicious"`, `reasons` contiene `"hash_in_blocklist"` | Test de integración con seed |
| CA-05 | `GET /api/v1/scans` con datos | HTTP 200, orden desc por `scanned_at`, paginación correcta | Test de integración |
| CA-06 | Análisis de archivo ≤ 10 MB | Tiempo total < 2 s (p95) | Benchmark |

---

## 9. Definición de Terminado del MVP

El MVP se considera terminado cuando **todas** estas casillas están
marcadas:

- [x] Ambos endpoints implementados y visibles en `/docs`.
- [x] Los criterios de aceptación (CA-01 a CA-05) pasan en tests automatizados y CI.
- [x] Cobertura de tests ≥ 80 % (`service.py` al 100 %, total > 95 % con BD).
- [x] `ruff check` y `bandit` sin hallazgos.
- [x] `pip-audit` sin vulnerabilidades conocidas en `requirements.txt`.
- [x] README con instrucciones de ejecución local probadas desde cero.
- [x] Imagen Docker multi-stage no-root construida y ejecutada localmente con éxito.
- [ ] Despliegue en la nube accesible por URL pública (opcional / Bloque 8).
- [x] Workflow de GitHub Actions ejecutando tests y controles DevSecOps en cada PR.
- [x] `docs/scope.md`, `docs/project-context.md` y `docs/api-contract.md` versionados.

---

## 10. Deuda técnica asumida (consciente)

Las siguientes limitaciones son **decisiones conscientes** del proyecto, no
olvidos. Se documentan para que el lector (o el entrevistador) sepa que
fueron evaluadas y pospuestas con criterio:

- **Autenticación por API Key única (sin RBAC/JWT).** `GET /api/v1/scans`
  se protegió con `X-API-Key` (*fail-closed* con `secrets.compare_digest`),
  dejando un esquema multi-usuario con JWT y roles para v2.
- **Rate limiting en memoria (no distribuido).** `SlowAPI` protege con
  `5/minute` por IP en una instancia; en un despliegue horizontal multi-réplica
  requerirá backend en Redis.
- **Sin integración con antivirus externo.** El veredicto `clean` significa que
  superó la validación preliminar de magic bytes/extensión y no figura en
  `blocklist`, no que esté certificado libre de malware desconocido (v2: ClamAV/YARA).
- **Sin almacenamiento del archivo.** Imposibilita análisis posteriores
  o re-procesamiento, pero elimina riesgos de path traversal y
  retención de contenido potencialmente malicioso.
- **Sin UI.** Solo API y documentación OpenAPI.
- **Blocklist poblada manualmente.** No hay endpoint de gestión de
  hashes; se usa `scripts/seed_blocklist.py`.

---

## 11. Registro de decisiones

| ID | Decisión | Alternativa descartada | Motivo |
|---|---|---|---|
| A | A2: `X-API-Key` en historial (`GET /scans`), `POST /scans` público con rate limit | A1 (sin auth), A3 (JWT completo) | Evita enumeración del historial sin inflar el alcance del MVP; JWT queda para v2. |
| B | B3: `suspicious` = fallo de validación o hash en blocklist | B1 (solo validación), B2 (solo blocklist) | Coincide con el caso de uso original de consulta a BD interna. |
| C | C1: archivo en memoria, se descarta tras análisis | C2 (disco temporal) | Elimina superficie de ataque y job de limpieza. |
| D | Allowlist PDF, PNG, JPEG validada por magic bytes | Validar solo por extensión | Extensión y `Content-Type` son falsificables. |
| E | Dos endpoints: `POST` y `GET /scans` | Un solo endpoint | El caso de uso de administrador requiere el GET. |
| F | Contrato con `reasons[]` y `scanned_at` único | Solo `status` + `timestamps` | `reasons` hace que la API diagnostique, no solo etiquete. |
