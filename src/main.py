from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from src.core.limiter import limiter
from src.modules.scans.router import router as scans_router

app = FastAPI(
    title="File Sentinel API",
    description="API de Diagnóstico y Seguridad de Archivos (MVP)",
    version="1.0.0",
)

# Registrar el Rate Limiter en la aplicación
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Configuración de Ciberseguridad: CORS (Control de acceso)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # En producción, cambiar "*" por tu dominio real
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "service": "file-sentinel-api"}


app.include_router(scans_router)
