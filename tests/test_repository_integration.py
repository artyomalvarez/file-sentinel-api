import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from src.core.config import settings
from src.modules.scans.models import Blocklist, ScanRecord
from src.modules.scans.repository import ScanRepository

RUN_DB_TESTS = os.getenv("RUN_DB_TESTS") == "1"

pytestmark = pytest.mark.skipif(
    not RUN_DB_TESTS,
    reason="Pruebas de integración con PostgreSQL desactivadas (exporta RUN_DB_TESTS=1)",
)


async def test_repository_crud_and_blocklist_against_postgres():
    engine = create_async_engine(settings.async_database_url, echo=False)
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    test_hash = f"ci_{uuid4().hex}".ljust(64, "0")[:64]
    record_id = uuid4()

    try:
        async with session_factory() as session:
            repo = ScanRepository(session)

            # 1. Inicialmente el hash de prueba no está en la blocklist
            assert await repo.check_blocklist(test_hash) is False

            # 2. Insertamos el hash en la blocklist y verificamos detección
            session.add(Blocklist(sha256_hash=test_hash, reason="integration_test"))
            await session.commit()
            assert await repo.check_blocklist(test_hash) is True

            # 3. Creamos un registro de escaneo y verificamos paginación real
            created = await repo.create_scan_record(
                {
                    "id": record_id,
                    "filename": "integration_test.pdf",
                    "sha256_hash": test_hash,
                    "size_bytes": 128,
                    "detected_mime": "application/pdf",
                    "status": "suspicious",
                    "reasons": ["hash_in_blocklist"],
                    "scanned_at": datetime.now(UTC),
                }
            )
            assert created.id == record_id

            items, total = await repo.get_scan_records(page=1, size=20)
            assert total >= 1
            assert any(item.id == record_id for item in items)

            # 4. Limpieza de los registros de prueba
            await session.execute(delete(ScanRecord).where(ScanRecord.id == record_id))
            await session.execute(delete(Blocklist).where(Blocklist.sha256_hash == test_hash))
            await session.commit()
    finally:
        await engine.dispose()
