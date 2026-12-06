import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from uuid import uuid4

import filetype

from src.modules.scans.models import ScanRecord
from src.modules.scans.repository import ScanRepository

logger = logging.getLogger("file_sentinel.audit")

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB (RNF-02)
CHUNK_SIZE = 64 * 1024  # 64 KB por chunk para procesamiento en streaming
HEADER_SAMPLE_SIZE = 262  # filetype necesita máx. 261 bytes para magic bytes
MAX_FILENAME_LENGTH = 255

ALLOWED_MIME_EXTENSIONS: dict[str, set[str]] = {
    "application/pdf": {".pdf"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
}


class FileTooLargeError(Exception):
    """Se lanza cuando el archivo supera el límite máximo permitido en bytes."""


class EmptyFileError(Exception):
    """Se lanza cuando el archivo subido está vacío (0 bytes)."""


class AsyncReadableStream(Protocol):
    async def read(self, size: int = -1) -> bytes: ...


def sanitize_filename(filename: str | None) -> str:
    """Elimina cualquier ruta relativa/absoluta (Path Traversal) y recorta a 255 chars."""
    if not filename:
        return "unknown"
    # Normaliza separadores de Windows y Linux antes de extraer el nombre base
    normalized = filename.replace("\\", "/")
    clean_name = Path(normalized).name.strip()
    if not clean_name or clean_name in {".", ".."}:
        return "unknown"
    return clean_name[:MAX_FILENAME_LENGTH]


def detect_mime_and_check_match(
    header_bytes: bytes, sanitized_filename: str
) -> tuple[str, bool]:
    """
    Detecta el MIME real por magic bytes y verifica que:
    1) Esté en la lista blanca (ALLOWED_MIME_EXTENSIONS).
    2) Coincida con la extensión declarada en el nombre del archivo.
    Retorna (detected_mime, has_mime_mismatch).
    """
    kind = filetype.guess(header_bytes)
    if not kind:
        return "unknown/unknown", True

    detected_mime = kind.mime
    allowed_exts = ALLOWED_MIME_EXTENSIONS.get(detected_mime)
    if not allowed_exts:
        return detected_mime, True

    extension = Path(sanitized_filename).suffix.lower()
    if extension not in allowed_exts:
        return detected_mime, True

    return detected_mime, False


class ScanService:
    """Lógica de negocio pura del módulo de escaneos (sin HTTP ni SQL directo)."""

    def __init__(self, repository: ScanRepository):
        self.repository = repository

    async def scan_file(
        self, file_stream: AsyncReadableStream, filename: str | None
    ) -> ScanRecord:
        """
        Lee el archivo en streaming en memoria, calcula su SHA-256 real,
        valida que no esté vacío y <= 10 MB, verifica magic bytes vs extensión,
        consulta la blocklist, persiste metadatos y emite un log estructurado de auditoría.
        """
        started_at = time.perf_counter()
        hasher = hashlib.sha256()
        total_size = 0
        header_buffer = bytearray()

        while True:
            chunk = await file_stream.read(CHUNK_SIZE)
            if not chunk:
                break

            total_size += len(chunk)
            if total_size > MAX_FILE_SIZE:
                raise FileTooLargeError(
                    "El archivo supera el límite permitido de 10 MB"
                )

            hasher.update(chunk)
            if len(header_buffer) < HEADER_SAMPLE_SIZE:
                needed = HEADER_SAMPLE_SIZE - len(header_buffer)
                header_buffer.extend(chunk[:needed])

        if total_size == 0:
            raise EmptyFileError("El archivo está vacío (0 bytes)")

        sha256_hash = hasher.hexdigest()
        safe_filename = sanitize_filename(filename)

        detected_mime, mime_mismatch = detect_mime_and_check_match(
            bytes(header_buffer), safe_filename
        )

        reasons: list[str] = []
        if mime_mismatch:
            reasons.append("mime_mismatch")

        is_blocked = await self.repository.check_blocklist(sha256_hash)
        if is_blocked:
            reasons.append("hash_in_blocklist")

        scan_status = "suspicious" if reasons else "clean"

        scan_data = {
            "id": uuid4(),
            "filename": safe_filename,
            "sha256_hash": sha256_hash,
            "size_bytes": total_size,
            "detected_mime": detected_mime,
            "status": scan_status,
            "reasons": reasons,
            "scanned_at": datetime.now(UTC),
        }

        record = await self.repository.create_scan_record(scan_data)
        duration_ms = round((time.perf_counter() - started_at) * 1000, 2)

        logger.info(
            json.dumps(
                {
                    "event": "file_scanned",
                    "scan_id": str(record.id),
                    "sha256": record.sha256_hash,
                    "status": record.status,
                    "duration_ms": duration_ms,
                }
            )
        )

        return record

    async def list_scans(self, page: int, size: int) -> tuple[list[ScanRecord], int]:
        """Obtiene el historial paginado de análisis."""
        return await self.repository.get_scan_records(page, size)
