from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_db
from src.core.limiter import limiter
from src.core.security import verify_admin_api_key
from src.modules.scans.repository import ScanRepository
from src.modules.scans.schemas import ScanListResponse, ScanResponse
from src.modules.scans.service import EmptyFileError, FileTooLargeError, ScanService

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])


def get_scan_service(db: Annotated[AsyncSession, Depends(get_db)]) -> ScanService:
    """Inyección de dependencias de la capa de servicio."""
    return ScanService(ScanRepository(db))


@router.post("", response_model=ScanResponse, status_code=status.HTTP_200_OK)
@limiter.limit("5/minute")  # Máximo 5 subidas por minuto por IP
async def upload_and_scan(
    request: Request,  # Requerido por slowapi
    file: Annotated[UploadFile, File(description="Archivo a analizar (Max 10MB)")],
    service: Annotated[ScanService, Depends(get_scan_service)],
):
    """
    Sube un archivo, calcula su SHA-256 en streaming, valida magic bytes y lista negra,
    y guarda los metadatos de auditoría en PostgreSQL.
    """
    try:
        db_record = await service.scan_file(file, file.filename)
    except EmptyFileError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except FileTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc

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


@router.get(
    "",
    response_model=ScanListResponse,
    dependencies=[Depends(verify_admin_api_key)],
)
async def list_scans(
    service: Annotated[ScanService, Depends(get_scan_service)],
    page: int = Query(1, ge=1, description="Número de página"),
    size: int = Query(20, ge=1, le=100, description="Elementos por página (máx 100)"),
):
    """
    Lista el historial de análisis leyendo desde PostgreSQL (requiere X-API-Key).
    """
    items, total = await service.list_scans(page, size)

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
