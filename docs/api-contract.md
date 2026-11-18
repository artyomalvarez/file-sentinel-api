# Contrato de API — File Sentinel API (v1)

> Documento de especificación de endpoints y modelos de datos para la versión 1.0 (MVP).
> Define la interfaz que expone el backend para clientes y consumidores.

---

## 1. Información General

- **Base URL:** `/api/v1`
- **Versión de API:** `1.0.0`
- **Formato de datos:** JSON (salvo uploads `multipart/form-data`)
- **Documentación interactiva:** `/docs` (Swagger UI) y `/redoc` (ReDoc)

---

## 2. Endpoints

### 2.1. Escanear Archivo

Recibe un archivo por HTTP, analiza su hash SHA-256, determina su tipo MIME real por magic bytes y devuelve el veredicto de seguridad.

- **Método:** `POST`
- **Ruta:** `/api/v1/scans`
- **Content-Type:** `multipart/form-data`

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
- **`413 Payload Too Large`**: El archivo excede el tamaño máximo permitido (10 MB).
- **`422 Unprocessable Entity`**: Archivo ausente o vacío (0 bytes).

---

### 2.2. Listar Historial de Escaneos

Consulta los registros de auditoría de análisis realizados previamente, ordenados de forma descendente por fecha (`scanned_at`).

- **Método:** `GET`
- **Ruta:** `/api/v1/scans`
- **Content-Type:** `application/json`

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

---

## 3. Esquemas de Datos (Schemas)

### 3.1. `ScanResponse`
| Campo | Tipo | Descripción |
|---|---|---|
| `scan_id` | `UUID` | Identificador único del escaneo. |
| `filename` | `string` | Nombre original del archivo recibido. |
| `sha256_hash` | `string` | Hash SHA-256 en formato hexadecimal (64 caracteres). |
| `size_bytes` | `integer` | Tamaño del archivo en bytes. |
| `detected_mime` | `string` | Tipo MIME detectado mediante inspección de magic bytes. |
| `status` | `string` (`"clean"` \| `"suspicious"`) | Veredicto de seguridad. |
| `reasons` | `List[string]` | Lista de motivos en caso de veredicto `suspicious` (`mime_mismatch`, `hash_in_blocklist`). Vacío si `clean`. |
| `scanned_at` | `datetime` | Marca de tiempo UTC en formato ISO 8601. |

### 3.2. `ScanListResponse`
| Campo | Tipo | Descripción |
|---|---|---|
| `items` | `List[ScanResponse]` | Lista de escaneos para la página solicitada. |
| `total` | `integer` | Total de registros existentes en base de datos. |
| `page` | `integer` | Página actual consultada. |
| `size` | `integer` | Tamaño de página actual. |
