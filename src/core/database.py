from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from src.core.config import settings

# Creamos el motor asíncrono
engine = create_async_engine(settings.DATABASE_URL, echo=True)

# Creamos la fábrica de sesiones
AsyncSessionLocal = async_sessionmaker(
    bind=engine, class_=AsyncSession, expire_on_commit=False
)

# Clase base para nuestros modelos
class Base(DeclarativeBase):
    pass

# Dependencia para inyectar la sesión de BD en los endpoints
async def get_db():
    async with AsyncSessionLocal() as session:
        yield session