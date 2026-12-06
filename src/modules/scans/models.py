from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base


class ScanRecord(Base):
        __tablename__ = "scan_records"                                                                      
                                                                                                            
        id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)                                   
        filename: Mapped[str] = mapped_column(String(255))                                                  
        sha256_hash: Mapped[str] = mapped_column(String(64), index=True)                                    
        size_bytes: Mapped[int] = mapped_column(Integer)                                                    
        detected_mime: Mapped[str] = mapped_column(String(100))
        status: Mapped[str] = mapped_column(String(20))                                                     
        reasons: Mapped[list[str]] = mapped_column(JSON, default=list)                                      
        scanned_at: Mapped[datetime] = mapped_column(                                                       
            DateTime(timezone=True), server_default=func.now()                                              
        )


class Blocklist(Base):                                                                                  
        __tablename__ = "blocklist"                                                                         
        sha256_hash: Mapped[str] = mapped_column(String(64), primary_key=True)                              
        reason: Mapped[str | None] = mapped_column(String(255), nullable=True)                             