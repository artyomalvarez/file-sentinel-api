# Contrato de API — File Sentinel API (v1)

> Documento de especificación de endpoints y modelos de datos para la versión 1.0.
> Define la interfaz HTTP que expone el backend para clientes y consumidores.

---

## 1. Información General

- **Base URL:** `/api/v1`
- **Versión de API:** `1.0.0`
- **Formato de datos:** JSON (salvo uploads `multipart/form-data`)
- **Documentación interactiva:** `/docs` (Swagger UI) y `/redoc` (ReDoc)
- **Endpoints auxiliares:** `GET /` (redirección `307` a `/docs`) y `GET /health` (`200 OK`)

---

## 2. Endpoints

### 2.1. Escanear Archivo

Recibe un archivo por HTTP, valida tamaño máximo en capa HTTP y en streaming, calcula su hash SHA-256, determina su tipo MIME real por magic bytes y coherencia con la extensión, verifica la blocklist y devuelve el veredicto preliminar de seguridad.

- **Método:** `POST`
- **Ruta:** `/api/v1/scans`
- **Content-Type:** `multipart/form-data`
- **Rate Limit:** `5/minute` por IP origen (`429 Too Many Requests` al superar el límite).

#### Parámetros del Request:
| Campo | Tipo | Requerido | Descripción |
|---|---|---|---|
| `file` | `UploadFile` (binary) | Sí | Archivo a analizar (formatos permitidos: PDF, PNG, JPG/JPEG). Tamaño máximo: 10 MB. |

#### Respuestas:

##### `200 OK` — Análisis completado exitosamente
```json
{
  "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "filename": "documento.pdf",
  "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "size_bytes": 102400,
  "detected_mime": "application/pdf",
  "status": "clean",
  "reasons": [],
  "scanned_at": "2026-11-17T17:30:00Z"
}
```

> **Nota sobre `status: "clean"`:** Indica que el archivo superó los controles preliminares implementados (magic bytes, coherencia de extensión y ausencia del SHA-256 en la `blocklist`). **No certifica** ausencia de malware desconocido o exploits embebidos sin análisis antivirus profundo.

Ejemplo de archivo sospechoso:
```json
{
  "scan_id": "8a7c29e1-6382-4ef9-90bc-df15e1948ba2",
  "filename": "malware_disfrazado.pdf",
  "sha256_hash": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "size_bytes": 204850,
  "detected_mime": "application/zip",
  "status": "suspicious",
  "reasons": [
    "mime_mismatch"
  ],
  "scanned_at": "2026-11-17T17:30:00Z"
}
```

##### Códigos de error esperados:
- **`413 Content Too Large`**: El archivo supera los 10 MB o el cuerpo HTTP excede el límite configurado en `MaxBodySizeMiddleware`.
- **`422 Unprocessable Content`**: Archivo ausente o vacío (`0` bytes).
- **`429 Too Many Requests`**: Se excedió el límite de `5` peticiones por minuto por IP.

---

### 2.2. Listar Historial de Escaneos

Consulta los registros de auditoría de análisis realizados previamente, ordenados de forma descendente por fecha (`scanned_at`).

- **Método:** `GET`
- **Ruta:** `/api/v1/scans`
- **Autenticación:** Requiere cabecera `X-API-Key` válida (configurada vía `ADMIN_API_KEY`; responde *fail-closed* con `401 Unauthorized` si falta, es incorrecta o no hay clave configurada).
- **Content-Type:** `application/json`

#### Headers:
| Header | Tipo | Requerido | Descripción |
|---|---|---|---|
| `X-API-Key` | `string` | Sí | Clave administrativa validada en tiempo constante (`secrets.compare_digest`). |

#### Query Parameters:
| Parámetro | Tipo | Requerido | Default | Descripción |
|---|---|---|---|---|
| `page` | `integer` | No | `1` | Número de página (mínimo 1). |
| `size` | `integer` | No | `20` | Cantidad de elementos por página (mínimo 1, máximo 100). |

#### Respuestas:

##### `200 OK` — Historial obtenido correctamente
```json
{
  "items": [
    {
      "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "filename": "documento.pdf",
      "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size_bytes": 102400,
      "detected_mime": "application/pdf",
      "status": "clean",
      "reasons": [],
      "scanned_at": "2026-11-17T17:30:00Z"
    }
  ],
  "total": 1,
  "page": 1,
  "size": 20
}
```

##### Códigos de error esperados:
- **`401 Unauthorized`**: Cabecera `X-API-Key` ausente, inválida o `ADMIN_API_KEY` sin configurar.

---

## 3. Esquemas de Datos (Schemas)

### 3.1. `ScanResponse`
| Campo | Tipo | Descripción |
|---|---|---|
| `scan_id` | `UUID` | Identificador único del escaneo. |
| `filename` | `string` | Nombre base sanitizado del archivo (sin rutas relativas/absolutas, máx. 255 caracteres). |
| `sha256_hash` | `string` | Hash SHA-256 en formato hexadecimal (64 caracteres). |
| `size_bytes` | `integer` | Tamaño del archivo en bytes. |
| `detected_mime` | `string` | Tipo MIME detectado mediante inspección de magic bytes (`unknown/unknown` si no se reconoce). |
| `status` | `string` (`"clean"` \| `"suspicious"`) | Veredicto preliminar de seguridad. |
| `reasons` | `list[string]` | Motivos si es `suspicious` (`mime_mismatch`, `hash_in_blocklist`). Vacío si `clean`. |
| `scanned_at` | `datetime` | Marca de tiempo UTC en formato ISO 8601. |

### 3.2. `ScanListResponse`
| Campo | Tipo | Descripción |
|---|---|---|
| `items` | `list[ScanResponse]` | Lista de escaneos para la página solicitada. |
| `total` | `integer` | Total de registros existentes en base de datos. |
| `page` | `integer` | Página actual consultada. |
| `size` | `integer` | Tamaño de página actual. |
