from datetime import datetime, timezone
from uuid import uuid4
import filetype
from fastapi import APIRouter, UploadFile, File, Query, Depends, status, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_db
from src.core.limiter import limiter
from src.modules.scans.schemas import ScanResponse, ScanListResponse
from src.modules.scans.repository import ScanRepository

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
ALLOWED_MIMES = ["application/pdf", "image/png", "image/jpeg"]


@router.post("", response_model=ScanResponse, status_code=status.HTTP_200_OK)
@limiter.limit("5/minute")  # ESCUDO 3: Máximo 5 subidas por minuto por IP
async def upload_and_scan(
    request: Request,  # Requerido por slowapi
    file: UploadFile = File(..., description="Archivo a analizar (Max 10MB)"),
    db: AsyncSession = Depends(get_db),
):
    """
    Sube un archivo, valida su tamaño y magic bytes, consulta la lista negra y guarda el resultado.
    """
    repo = ScanRepository(db)

    # ESCUDO 2: Validar tamaño (Prevención DoS - OWASP A05)
    file.file.seek(0, 2)  # Ir al final del archivo
    file_size = file.file.tell()
    file.file.seek(0)  # Volver al inicio

    if file_size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="El archivo supera el límite permitido de 10 MB",
        )

    # Leer el contenido en memoria (nunca se guarda en disco)
    content = await file.read()

    # ESCUDO 1: Validación de Magic Bytes (OWASP A04/A05)
    kind = filetype.guess(content)
    if not kind:
        detected_mime = "unknown/unknown"
        reasons = ["mime_mismatch"]
        scan_status = "suspicious"
    else:
        detected_mime = kind.mime
        if detected_mime not in ALLOWED_MIMES:
            reasons = ["mime_mismatch"]
            scan_status = "suspicious"
        else:
            reasons = []
            scan_status = "clean"

    # TODO (Bloque 5): Calcular el SHA-256 real del archivo
    mock_hash = f"mock_hash_{uuid4().hex[:8]}"

    # Verificamos la lista negra
    is_blocked = await repo.check_blocklist(mock_hash)
    if is_blocked:
        scan_status = "suspicious"
        reasons.append("hash_in_blocklist")

    scan_data = {
        "id": uuid4(),
        "filename": file.filename or "unknown",
        "sha256_hash": mock_hash,
        "size_bytes": file_size,
        "detected_mime": detected_mime,
        "status": scan_status,
        "reasons": reasons,
        "scanned_at": datetime.now(timezone.utc),
    }

    db_record = await repo.create_scan_record(scan_data)

    return ScanResponse(
        scan_id=db_record.id,
        filename=db_record.filename,
        sha256_hash=db_record.sha256_hash,
        size_bytes=db_record.size_bytes,
        detected_mime=db_record.detected_mime,
        status=db_record.status,
        reasons=db_record.reasons,
        scanned_at=db_record.scanned_at,
    )


@router.get("", response_model=ScanListResponse)
async def list_scans(
    page: int = Query(1, ge=1, description="Número de página"),
    size: int = Query(20, ge=1, le=100, description="Elementos por página (máx 100)"),
    db: AsyncSession = Depends(get_db),
):
    """
    Lista el historial de análisis leyendo desde PostgreSQL.
    """
    repo = ScanRepository(db)
    items, total = await repo.get_scan_records(page, size)

    response_items = [
        ScanResponse(
            scan_id=item.id,
            filename=item.filename,
            sha256_hash=item.sha256_hash,
            size_bytes=item.size_bytes,
            detected_mime=item.detected_mime,
            status=item.status,
            reasons=item.reasons,
            scanned_at=item.scanned_at,
        )
        for item in items
    ]

    return ScanListResponse(items=response_items, total=total, page=page, size=size)
