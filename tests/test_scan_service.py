import hashlib
import json
import logging
from io import BytesIO

import pytest

from src.modules.scans.models import ScanRecord
from src.modules.scans.service import (
    MAX_FILE_SIZE,
    EmptyFileError,
    FileTooLargeError,
    ScanService,
    sanitize_filename,
)

# Cabeceras reales (magic bytes) mínimas válidas para pruebas
VALID_PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
VALID_PNG = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    b"\x90wS\xde\x00\x00\x00\x00IEND\xaeB`\x82"
)
VALID_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
ZIP_HEADER = b"PK\x03\x04\x14\x00\x00\x00\x00\x00"
EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
EICAR_SHA256 = hashlib.sha256(EICAR_BYTES).hexdigest()


class AsyncBytesStream:
    """Simula un UploadFile asíncrono en memoria sin tocar el disco."""

    def __init__(self, data: bytes):
        self._buffer = BytesIO(data)

    async def read(self, size: int = -1) -> bytes:
        return self._buffer.read(size)


class FakeScanRepository:
    """Repositorio en memoria para pruebas unitarias aisladas."""

    def __init__(self, blocked_hashes: set[str] | None = None):
        self.blocked_hashes = blocked_hashes or set()
        self.records: list[ScanRecord] = []

    async def create_scan_record(self, scan_data: dict) -> ScanRecord:
        record = ScanRecord(**scan_data)
        self.records.append(record)
        return record

    async def get_scan_records(self, page: int, size: int) -> tuple[list[ScanRecord], int]:
        offset = (page - 1) * size
        ordered = list(reversed(self.records))
        return ordered[offset : offset + size], len(self.records)

    async def check_blocklist(self, sha256_hash: str) -> bool:
        return sha256_hash in self.blocked_hashes


async def test_scan_valid_pdf_returns_clean_and_real_sha256():
    repo = FakeScanRepository()
    service = ScanService(repo)

    record = await service.scan_file(AsyncBytesStream(VALID_PDF), "contrato.pdf")

    assert record.status == "clean"
    assert record.reasons == []
    assert record.detected_mime == "application/pdf"
    assert record.size_bytes == len(VALID_PDF)
    assert record.sha256_hash == hashlib.sha256(VALID_PDF).hexdigest()
    assert len(repo.records) == 1


async def test_scan_valid_png_and_jpeg_return_clean():
    repo = FakeScanRepository()
    service = ScanService(repo)

    png_record = await service.scan_file(AsyncBytesStream(VALID_PNG), "foto.png")
    jpg_record = await service.scan_file(AsyncBytesStream(VALID_JPEG), "imagen.JPEG")

    assert png_record.status == "clean"
    assert png_record.detected_mime == "image/png"
    assert jpg_record.status == "clean"
    assert jpg_record.detected_mime == "image/jpeg"


async def test_scan_fake_pdf_plain_text_returns_suspicious():
    repo = FakeScanRepository()
    service = ScanService(repo)

    record = await service.scan_file(
        AsyncBytesStream(b"esto es texto plano, no un PDF"), "falso.pdf"
    )

    assert record.status == "suspicious"
    assert record.detected_mime == "unknown/unknown"
    assert record.reasons == ["mime_mismatch"]


async def test_scan_png_disguised_as_pdf_triggers_mime_mismatch():
    repo = FakeScanRepository()
    service = ScanService(repo)

    record = await service.scan_file(AsyncBytesStream(VALID_PNG), "disfrazado.pdf")

    assert record.status == "suspicious"
    assert record.detected_mime == "image/png"
    assert record.reasons == ["mime_mismatch"]


async def test_scan_disallowed_real_mime_zip_triggers_mime_mismatch():
    repo = FakeScanRepository()
    service = ScanService(repo)

    record = await service.scan_file(AsyncBytesStream(ZIP_HEADER), "archivo.zip")

    assert record.status == "suspicious"
    assert record.detected_mime == "application/zip"
    assert record.reasons == ["mime_mismatch"]


async def test_scan_blocklisted_valid_pdf_triggers_hash_in_blocklist():
    pdf_hash = hashlib.sha256(VALID_PDF).hexdigest()
    repo = FakeScanRepository(blocked_hashes={pdf_hash})
    service = ScanService(repo)

    record = await service.scan_file(AsyncBytesStream(VALID_PDF), "malicioso.pdf")

    assert record.status == "suspicious"
    assert record.reasons == ["hash_in_blocklist"]


async def test_scan_eicar_triggers_both_mime_mismatch_and_blocklist():
    repo = FakeScanRepository(blocked_hashes={EICAR_SHA256})
    service = ScanService(repo)

    record = await service.scan_file(AsyncBytesStream(EICAR_BYTES), "eicar.pdf")

    assert record.status == "suspicious"
    assert record.sha256_hash == EICAR_SHA256
    assert record.reasons == ["mime_mismatch", "hash_in_blocklist"]


async def test_scan_file_exceeding_10mb_raises_error_without_persisting():
    repo = FakeScanRepository()
    service = ScanService(repo)
    oversized_stream = AsyncBytesStream(b"A" * (MAX_FILE_SIZE + 1))

    with pytest.raises(FileTooLargeError):
        await service.scan_file(oversized_stream, "gigante.pdf")

    assert len(repo.records) == 0


async def test_scan_empty_file_raises_empty_file_error():
    repo = FakeScanRepository()
    service = ScanService(repo)

    with pytest.raises(EmptyFileError):
        await service.scan_file(AsyncBytesStream(b""), "vacio.pdf")

    assert len(repo.records) == 0


async def test_scan_emits_structured_audit_log(caplog: pytest.LogCaptureFixture):
    repo = FakeScanRepository()
    service = ScanService(repo)

    with caplog.at_level(logging.INFO, logger="file_sentinel.audit"):
        record = await service.scan_file(AsyncBytesStream(VALID_PDF), "audit.pdf")

    assert len(caplog.records) == 1
    payload = json.loads(caplog.records[0].message)
    assert payload["event"] == "file_scanned"
    assert payload["scan_id"] == str(record.id)
    assert payload["sha256"] == record.sha256_hash
    assert payload["status"] == "clean"
    assert isinstance(payload["duration_ms"], float)


async def test_list_scans_returns_paginated_items():
    repo = FakeScanRepository()
    service = ScanService(repo)
    await service.scan_file(AsyncBytesStream(VALID_PDF), "uno.pdf")
    await service.scan_file(AsyncBytesStream(VALID_PNG), "dos.png")

    items, total = await service.list_scans(page=1, size=1)

    assert total == 2
    assert len(items) == 1
    assert items[0].filename == "dos.png"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../etc/passwd.pdf", "passwd.pdf"),
        ("C:\\Windows\\..\\evil.pdf", "evil.pdf"),
        (None, "unknown"),
        ("", "unknown"),
        ("..", "unknown"),
        ("a" * 300 + ".pdf", "a" * 255),
    ],
)
def test_sanitize_filename_prevents_path_traversal(raw: str | None, expected: str):
    assert sanitize_filename(raw) == expected
