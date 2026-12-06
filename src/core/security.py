import secrets
from typing import Annotated

from fastapi import HTTPException, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from src.core.config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def verify_admin_api_key(
    api_key: Annotated[str | None, Security(api_key_header)],
) -> str:
    """
    Protege endpoints administrativos (como el historial de escaneos) mediante X-API-Key.
    Falla cerrado (fail-closed) si ADMIN_API_KEY no está configurada o no coincide.
    Usa secrets.compare_digest para prevenir ataques de temporización (timing attacks).
    """
    expected_key = settings.ADMIN_API_KEY
    if not expected_key or not api_key or not secrets.compare_digest(api_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API Key inválida o ausente",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return api_key


class _RequestBodyTooLargeError(Exception):
    """Excepción interna cuando el cuerpo HTTP excede el límite permitido."""


class MaxBodySizeMiddleware:
    """
    Middleware ASGI que limita el tamaño total del cuerpo HTTP ANTES de que
    Starlette parsee el formulario multipart o escriba archivos temporales.
    Cubre tanto peticiones con Content-Length como transferencias chunked.
    """

    def __init__(self, app: ASGIApp, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # 1. Validación temprana por cabecera Content-Length
        for header_name, header_value in scope.get("headers", []):
            if header_name.lower() == b"content-length":
                try:
                    content_length = int(header_value.decode("latin-1"))
                except ValueError:
                    response = JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Cabecera Content-Length inválida"},
                    )
                    await response(scope, receive, send)
                    return
                if content_length > self.max_body_bytes:
                    response = JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "La solicitud supera el límite máximo permitido"},
                    )
                    await response(scope, receive, send)
                    return

        # 2. Validación en streaming para transferencias chunked (sin Content-Length)
        received_bytes = 0
        limit_exceeded = False
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received_bytes, limit_exceeded
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_body_bytes:
                    limit_exceeded = True
                    raise _RequestBodyTooLargeError()
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            # Si ya se superó el límite, bloqueamos cualquier 400 que Starlette intente enviar
            if limit_exceeded:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _RequestBodyTooLargeError:
            pass

        if limit_exceeded and not response_started:
            response = JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": "La solicitud supera el límite máximo permitido"},
            )
            await response(scope, receive, send)
