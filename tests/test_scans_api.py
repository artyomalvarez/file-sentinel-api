import hashlib

import pytest
from httpx import ASGITransport, AsyncClient

from src.core.limiter import limiter
from src.main import app
from src.modules.scans.router import get_scan_service
from src.modules.scans.service import MAX_FILE_SIZE, ScanService
from tests.test_scan_service import (
    EICAR_BYTES,
    EICAR_SHA256,
    VALID_PDF,
    FakeScanRepository,
)


@pytest.fixture(autouse=True)
def reset_state():
    """Reinicia el almacenamiento en memoria del rate limiter y los overrides entre tests."""
    limiter._storage.reset()
    yield
    app.dependency_overrides.clear()
    limiter._storage.reset()


@pytest.fixture
def fake_repo() -> FakeScanRepository:
    repo = FakeScanRepository(blocked_hashes={EICAR_SHA256})
    app.dependency_overrides[get_scan_service] = lambda: ScanService(repo)
    return repo


async def test_root_redirects_to_docs():
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/", follow_redirects=False)

    assert response.status_code == 307
    assert response.headers["location"] == "/docs"


async def test_health_endpoint():
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "file-sentinel-api"}


async def test_post_scan_valid_pdf_and_list_scans(fake_repo: FakeScanRepository):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        post_resp = await client.post(
            "/api/v1/scans",
            files={"file": ("reporte.pdf", VALID_PDF, "application/pdf")},
        )
        list_resp = await client.get("/api/v1/scans?page=1&size=10")

    assert post_resp.status_code == 200
    body = post_resp.json()
    assert body["filename"] == "reporte.pdf"
    assert body["sha256_hash"] == hashlib.sha256(VALID_PDF).hexdigest()
    assert body["size_bytes"] == len(VALID_PDF)
    assert body["detected_mime"] == "application/pdf"
    assert body["status"] == "clean"
    assert body["reasons"] == []

    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert list_body["total"] == 1
    assert list_body["items"][0]["scan_id"] == body["scan_id"]


async def test_post_scan_eicar_returns_suspicious(fake_repo: FakeScanRepository):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/scans",
            files={"file": ("../../eicar.pdf", EICAR_BYTES, "application/pdf")},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["filename"] == "eicar.pdf"
    assert body["status"] == "suspicious"
    assert body["reasons"] == ["mime_mismatch", "hash_in_blocklist"]


async def test_post_scan_oversized_file_returns_413(fake_repo: FakeScanRepository):
    oversized = b"0" * (MAX_FILE_SIZE + 1)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/api/v1/scans",
            files={"file": ("grande.pdf", oversized, "application/pdf")},
        )

    assert response.status_code == 413
    assert "10 MB" in response.json()["detail"]


async def test_post_scan_rate_limit_blocks_sixth_request(fake_repo: FakeScanRepository):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        statuses = []
        for _ in range(6):
            resp = await client.post(
                "/api/v1/scans",
                files={"file": ("doc.pdf", VALID_PDF, "application/pdf")},
            )
            statuses.append(resp.status_code)

    assert statuses[:5] == [200, 200, 200, 200, 200]
    assert statuses[5] == 429
