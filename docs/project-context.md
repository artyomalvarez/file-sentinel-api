# Contexto y Arquitectura del Proyecto (File Sentinel API)

## 1. ¿Qué es este proyecto?
Una API de diagnóstico y seguridad de archivos. Recibe un archivo (PDF, PNG, JPG), calcula su hash SHA-256, valida su tipo real por magic bytes y devuelve si es `clean` o `suspicious`.

## 2. Stack Tecnológico
- **Lenguaje:** Python 3
- **Framework:** FastAPI (Asíncrono)
- **Base de Datos:** PostgreSQL (a implementar en el Bloque 3)
- **ORM:** SQLAlchemy 2.0 (Async)
- **Seguridad:** Validación estricta con Pydantic, sin persistencia de archivos en disco (todo en memoria), OWASP Top 10.

## 3. Arquitectura: Domain-Driven Design (DDD) Simplificado
Para mantener el código seguro y mantenible, NO usamos un solo archivo. Usamos una arquitectura por capas (Módulos):

- `src/main.py`: Solo arranca la app y une los módulos.
- `src/modules/scans/`: Todo lo relacionado con el escaneo de archivos.
  - `router.py`: Recibe las peticiones HTTP. (Aquí se aplican validaciones de seguridad de red y autenticación).
  - `schemas.py`: Modelos Pydantic. (Validan que los datos de entrada y salida sean exactos).
  - `service.py`: La lógica de negocio pura (cálculo de hashes, validación de magic bytes). No sabe nada de HTTP.
  - `repository.py`: (Futuro Bloque 3) Único punto de acceso a la base de datos.

## 4. Principios de Ciberseguridad Aplicados
1. **A01 (Broken Access Control):** La API no guarda archivos en disco, evitando Path Traversal.
2. **A03 (Injection):** Usaremos SQLAlchemy para evitar inyecciones SQL.
3. **A04 (Cryptographic Failures):** Uso de SHA-256 para integridad y validación real de archivos.
4. **Validación de Entrada:** Todo pasa por Pydantic antes de tocar la lógica de negocio.
