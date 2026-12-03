import asyncio
import sys
from pathlib import Path

# Permite ejecutar el script directamente con: python scripts/seed_blocklist.py
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import select
from src.core.database import AsyncSessionLocal, engine
from src.modules.scans.models import Blocklist


async def seed():
    async with AsyncSessionLocal() as session:
        # Usamos el hash falso que pusimos en el router para probar
        test_hash = "mock_hash_1234567890abcdef"

        result = await session.execute(
            select(Blocklist).where(Blocklist.sha256_hash == test_hash)
        )
        if not result.scalar_one_or_none():
            block = Blocklist(sha256_hash=test_hash, reason="test_malware")
            session.add(block)
            await session.commit()
            print(f"✅ Hash {test_hash} añadido a la lista negra.")
        else:
            print("ℹ️ El hash ya estaba en la lista negra.")

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(seed())
