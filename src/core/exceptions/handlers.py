from fastapi import Request, status
from fastapi.responses import JSONResponse
import logging

logger = logging.getLogger(__name__)

async def custom_http_exception_handler(request: Request, exc: Exception):
    logger.error(f"Internal Server Error for {request.url}: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Erro interno no motor de Guardrails."},
    )
