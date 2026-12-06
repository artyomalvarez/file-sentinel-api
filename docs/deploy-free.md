# Guía de Despliegue Gratuito (Render + Neon PostgreSQL)

Despliegue **0 USD (sin tarjeta de crédito)** usando tu contenedor Docker endurecido en **Render** y PostgreSQL serverless en **Neon**.

---

## Arquitectura del Despliegue

1. **Neon (`neon.tech`):** Aloja la base de datos PostgreSQL gestionada con SSL obligatorio.
2. **Render (`render.com`):** Construye tu [`Dockerfile`](../Dockerfile) multi-stage no-root usando el Blueprint [`render.yaml`](../render.yaml), ejecuta automáticamente `alembic upgrade head` en el arranque y levanta Uvicorn escuchando en `$PORT`.
3. **`src/core/config.py`:** Convierte automáticamente la URL de Neon (`postgresql://...?sslmode=require&channel_binding=require`) al formato compatible con SQLAlchemy + `asyncpg` (`postgresql+asyncpg://...?ssl=require`).

---

## Paso 1: Crear la Base de Datos Gratis en Neon

1. Entra a [neon.tech](https://neon.tech) e inicia sesión con tu cuenta de GitHub.
2. Crea un nuevo proyecto:
   - **Project name:** `file-sentinel-db`
   - **Postgres version:** `15` (o `16`)
   - **Region:** la más cercana (ej. `US East (N. Virginia)`).
3. En el dashboard del proyecto, pulsa **Connect** y copia la **Connection string** (empieza por `postgresql://...`). Guárdala para el Paso 3.

---

## Paso 2: Subir tus cambios a `main` en GitHub

[`render.yaml`](../render.yaml) despliega por defecto desde la rama `main`:

```bash
git add .
git commit -m "feat(deploy): add Render blueprint and asyncpg SSL normalization for Neon"
git push origin feature/api-contract
```
En GitHub, fusiona `feature/api-contract` → `dev` → `main` (verificando que pasen los 3 checks de GitHub Actions).

---

## Paso 3: Desplegar la API en Render (Blueprint)

1. Entra a [dashboard.render.com](https://dashboard.render.com) e inicia sesión con GitHub.
2. Haz clic en **New + → Blueprint**.
3. Selecciona el repositorio `file-sentinel-api`. Render detectará automáticamente [`render.yaml`](../render.yaml).
4. Cuando te pida las variables pendientes (`sync: false`):
   - **`DATABASE_URL`**: pega la Connection string de Neon del Paso 1.
   - **`ALLOWED_ORIGINS`**: coloca la URL pública que te asignará Render (por ejemplo `https://file-sentinel-api.onrender.com`; puedes ajustarla después si Render añade un sufijo).
   - **`ADMIN_API_KEY`**: Render la genera automáticamente segura (`generateValue: true`).
5. Pulsa **Deploy Blueprint**. En ~2–3 minutos verás `Your service is live 🎉`.

---

## Paso 4: Sembrar el hash de prueba EICAR en Neon (desde tu PC)

El plan gratuito de Render no incluye consola SSH interactiva, pero puedes correr el seed **una sola vez** desde tu terminal local apuntando a Neon:

```bash
DATABASE_URL="PEGA_AQUI_TU_URL_DE_NEON" .venv/bin/python scripts/seed_blocklist.py
```

---

## Paso 5: Verificar en Producción

*(Nota: en el plan Free de Render, el servicio entra en reposo tras 15 min sin tráfico y tarda ~30 s en responder la primera petición).*

1. **Healthcheck:** `https://<tu-app>.onrender.com/health` → `{"status":"ok","service":"file-sentinel-api"}`
2. **Swagger UI:** `https://<tu-app>.onrender.com/docs`
3. **Probar historial protegido:** copia el valor de `ADMIN_API_KEY` en Render (**Environment**) y ejecuta:
   ```bash
   curl -H "X-API-Key: TU_ADMIN_API_KEY" \
     "https://<tu-app>.onrender.com/api/v1/scans?page=1&size=10"
   ```
4. Añade tu URL pública al [`README.md`](../README.md) para compartirla en tu CV y LinkedIn.
