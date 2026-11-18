from pydantic import BaseModel, Field
from typing import List, Literal
from datetime import datetime
from uuid import UUID

class ScanResponse(BaseModel):
    scan_id: UUID = Field(..., description="Identificador único del escaneo (UUID v4)")
    filename: str = Field(..., description="Nombre original del archivo subido")
    sha256_hash: str = Field(..., description="Hash SHA-256 del contenido del archivo")
    size_bytes: int = Field(..., description="Tamaño del archivo en bytes")
    detected_mime: str = Field(..., description="Tipo MIME detectado por magic bytes")
    status: Literal["clean", "suspicious"] = Field(..., description="Veredicto de seguridad")
    reasons: List[str] = Field(default_factory=list, description="Motivos si es sospechoso")
    scanned_at: datetime = Field(..., description="Fecha y hora del escaneo en UTC")

class ScanListResponse(BaseModel):
    items: List[ScanResponse]
    total: int = Field(..., description="Total de registros en la base de datos")
    page: int = Field(..., description="Página actual")
    size: int = Field(..., description="Cantidad de elementos por página")
