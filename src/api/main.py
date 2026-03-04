from fastapi import FastAPI
import logging

from src.core.exceptions.handlers import custom_http_exception_handler
from src.precall.routers.validate import router as validate_router
from src.poscall.routers.validate_output import router as validate_output_router

logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="Mia Aguarde - API de Guardrails",
    description="API de validação Modular (pre-call e post-call) para modelos de linguagem.",
    version="2.0.0",
)

# Registra os handlers de exceção
app.add_exception_handler(Exception, custom_http_exception_handler)

# Health Check base
@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "ok", "service": "mia_aguarde_guardrails_v2"}

# Registra os Routers Modularizados
app.include_router(validate_router, prefix="/guards", tags=["Validation - Input"])
app.include_router(validate_output_router, prefix="/guards", tags=["Validation - Output"])

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
