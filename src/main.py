from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from src.modules.scans.router import router as scans_router

app = FastAPI(
    title="File Sentinel API",
    description="API de Diagnóstico y Seguridad de Archivos (MVP)",
    version="1.0.0"
)

# Configuración de Ciberseguridad: CORS (Control de acceso)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # En producción, cambiar "*" por tu dominio real (ej. https://tuapp.com)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Redirección amigable de la raíz a la documentación
@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/docs")

# Health check para Azure / Docker
@app.get("/health", tags=["System"])
def health_check():
    return {"status": "ok", "service": "file-sentinel-api"}

# Montamos el módulo de escaneos
app.include_router(scans_router)
