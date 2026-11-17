from pydantic import BaseModel, Field
from typing import List, Literal
from datetime import datetime
from uuid import UUID

class ScanResponse(BaseModel):
    scan_id: UUID
    filename: str
    sha256_hash: str
    size_bytes: int
    detected_mime: str
    status: Literal["clean", "suspicious"]
    reasons: List[str] = Field(default_factory=list)
    scanned_at: datetime

class ScanListResponse(BaseModel):
    items: List[ScanResponse]
    total: int
    page: int
    size: int