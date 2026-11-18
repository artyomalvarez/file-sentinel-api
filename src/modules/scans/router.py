from fastapi import APIRouter, UploadFile, File, Query, HTTPException, status
from datetime import datetime, timezone
from uuid import uuid4
from src.modules.scans.schemas import ScanResponse, ScanListResponse

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])

@router.post("", response_model=ScanResponse, status_code=status.HTTP_200_OK)
async def upload_and_scan(file: UploadFile = File(..., description="Archivo a analizar (Max 10MB)")):
    """
    Sube un archivo y devuelve un diagnóstico simulado.
    """
    # TODO (Bloque 5): Validar tamaño (RNF-02) antes de procesar.
    # if file.size > 10 * 1024 * 1024: raise HTTPException(413)
    
    return ScanResponse(
        scan_id=uuid4(),
        filename=file.filename or "unknown",
        sha256_hash="mock_hash_1234567890abcdef",
        size_bytes=102400,
        detected_mime="application/pdf",
        status="clean",
        reasons=[],
        scanned_at=datetime.now(timezone.utc)
    )

@router.get("", response_model=ScanListResponse)
async def list_scans(
    page: int = Query(1, ge=1, description="Número de página"),
    size: int = Query(20, ge=1, le=100, description="Elementos por página (máx 100)")
):
    """
    Lista el historial de análisis (simulado).
    """
    mock_item = ScanResponse(
        scan_id=uuid4(),
        filename="ejemplo.pdf",
        sha256_hash="mock_hash_1234567890abcdef",
        size_bytes=102400,
        detected_mime="application/pdf",
        status="clean",
        reasons=[],
        scanned_at=datetime.now(timezone.utc)
    )
    
    return ScanListResponse(items=[mock_item], total=1, page=page, size=size)
