import asyncio
import sys
from pathlib import Path

# Permite ejecutar el script directamente con: python scripts/seed_blocklist.py
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import select  # noqa: E402
from src.core.database import AsyncSessionLocal, engine  # noqa: E402
from src.modules.scans.models import Blocklist  # noqa: E402

# Hashes de prueba estándar de ciberseguridad (EICAR Standard Anti-Virus Test File)
SEED_HASHES = [
    (
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "eicar_test_file",
    ),
]


async def seed():
    async with AsyncSessionLocal() as session:
        for sha256_hash, reason in SEED_HASHES:
            result = await session.execute(
                select(Blocklist).where(Blocklist.sha256_hash == sha256_hash)
            )
            if not result.scalar_one_or_none():
                session.add(Blocklist(sha256_hash=sha256_hash, reason=reason))
                await session.commit()
                print(f"✅ Hash {sha256_hash} ({reason}) añadido a la lista negra.")
            else:
                print(f"ℹ️ El hash {sha256_hash} ya estaba en la lista negra.")

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(seed())
