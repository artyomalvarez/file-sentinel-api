from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class ScanResponse(BaseModel):
    scan_id: UUID = Field(..., description="Identificador único del escaneo (UUID v4)")
    filename: str = Field(..., description="Nombre sanitizado del archivo subido")
    sha256_hash: str = Field(..., description="Hash SHA-256 del contenido del archivo")
    size_bytes: int = Field(..., description="Tamaño del archivo en bytes")
    detected_mime: str = Field(..., description="Tipo MIME detectado por magic bytes")
    status: Literal["clean", "suspicious"] = Field(
        ...,
        description=(
            "Veredicto preliminar: 'clean' indica que superó las validaciones de "
            "magic bytes/extensión y no está en la blocklist (no certifica ausencia "
            "de malware desconocido)."
        ),
    )
    reasons: list[str] = Field(default_factory=list, description="Motivos si es sospechoso")
    scanned_at: datetime = Field(..., description="Fecha y hora del escaneo en UTC")


class ScanListResponse(BaseModel):
    items: list[ScanResponse]
    total: int = Field(..., description="Total de registros en la base de datos")
    page: int = Field(..., description="Página actual")
    size: int = Field(..., description="Cantidad de elementos por página")
