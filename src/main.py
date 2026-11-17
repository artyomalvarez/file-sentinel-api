from fastapi import FastAPI, UploadFile, File, Query
from src.schemas import ScanResponse, ScanListResponse
from datetime import datetime, timezone
from uuid import uuid4
from typing import List

app = FastAPI(
    title="File Sentinel API",
    description="API de Diagnóstico y Seguridad de Archivos (MVP)",
    version="1.0.0"
)

@app.post("/api/v1/scans", response_model=ScanResponse, status_code=200)
async def upload_and_scan(file: UploadFile = File(...)):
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

@app.get("/api/v1/scans", response_model=ScanListResponse)
async def list_scans(page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100)):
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
    
    return ScanListResponse(
        items=[mock_item],
        total=1,
        page=page,
        size=size
    )