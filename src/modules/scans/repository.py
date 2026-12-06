from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.modules.scans.models import Blocklist, ScanRecord


class ScanRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create_scan_record(self, scan_data: dict) -> ScanRecord:
        """Guarda un nuevo análisis en la base de datos."""
        db_record = ScanRecord(**scan_data)
        self.db.add(db_record)
        await self.db.commit()
        await self.db.refresh(db_record)
        return db_record

    async def get_scan_records(self, page: int, size: int) -> tuple[list[ScanRecord], int]:
        """Obtiene el historial paginado y el total de registros."""
        count_result = await self.db.execute(select(func.count()).select_from(ScanRecord))
        total = count_result.scalar_one()

        offset = (page - 1) * size
        result = await self.db.execute(
            select(ScanRecord)
            .order_by(ScanRecord.scanned_at.desc())
            .offset(offset)
            .limit(size)
        )
        items = list(result.scalars().all())
        return items, total

    async def check_blocklist(self, sha256_hash: str) -> bool:
        """Verifica si el hash está en la lista negra."""
        result = await self.db.execute(
            select(Blocklist).where(Blocklist.sha256_hash == sha256_hash)
        )
        return result.scalar_one_or_none() is not None
