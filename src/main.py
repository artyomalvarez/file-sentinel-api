from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from src.core.config import settings
from src.core.limiter import limiter
from src.core.security import MaxBodySizeMiddleware
from src.modules.scans.router import router as scans_router

app = FastAPI(
    title="File Sentinel API",
    description="API de Diagnóstico y Seguridad de Archivos (MVP)",
    version="1.0.0",
)

# Registrar el Rate Limiter en la aplicación
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Límite estricto de tamaño en la capa de entrada HTTP (antes de parsear multipart)
app.add_middleware(
    MaxBodySizeMiddleware,
    max_body_bytes=settings.MAX_REQUEST_BODY_BYTES,
)

# Configuración de Ciberseguridad: CORS restringido por variable de entorno
allowed_origins = settings.allowed_origins_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials="*" not in allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "service": "file-sentinel-api"}


app.include_router(scans_router)
