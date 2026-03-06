from fastapi import APIRouter, HTTPException, status, Request
import logging
import secrets
from src.core.schemas.models import GuardrailInput, GuardrailResponse
from src.poscall.services.evaluation import evaluate_output_with_guardrails

logger = logging.getLogger(__name__)

router = APIRouter()

OUTPUT_GUARDS_CONFIG = {
    "poscall-default_guard": ["S06", "S10"], 
    "poscall-strict_financial_guard": ["S07", "S08", "S09"],
    "poscall-content_moderation_guard": ["S06", "S10"], 
    "poscall-test_always_block_guard": ["S11"], 
    "poscall-full_paranoid_mode": ["S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10"] 
}

def extract_user_id(request: Request) -> str:
    # Common Azure App Service / Entra ID headers
    principal_name = request.headers.get("x-ms-client-principal-name")
    if principal_name:
        return principal_name
        
    oid = request.headers.get("x-ms-client-principal-id")
    if oid:
        return f"azure_oid_{oid}"
        
    caller_name = request.headers.get("x-user-id") or request.headers.get("authorization")
    if caller_name:
        # Avoid logging/tracing full sensitive tokens, just a simple hash or prefix if it's a bearer token
        if caller_name.lower().startswith("bearer "):
            return f"token_{hash(caller_name[-10:])}" 
        return caller_name
        
    return "anonymous_user"

@router.post("/{guard_name}/validate_output", response_model=GuardrailResponse, summary="Valida a saída do LLM (POST-CALL) usando Guardrails AI")
async def validate_output(guard_name: str, payload: GuardrailInput, request: Request):
    logger.info(f"[OUTPUT] Requisição recebida para o guard (URL): {guard_name}")

    model_text = ""
    if payload.llmOutput: model_text = payload.llmOutput
    elif payload.text: model_text = payload.text
    elif payload.messages:
        assistant_msgs = [msg.content for msg in payload.messages if msg.role == "assistant"]
        if assistant_msgs: model_text = assistant_msgs[-1] 

    if not model_text.strip():
        return GuardrailResponse(allowed=True, reason="Output vazio ou sem mensagem do assistente.")

    active_scanners = OUTPUT_GUARDS_CONFIG.get(guard_name)
    if not active_scanners:
        logger.warning(f"[OUTPUT] Guard '{guard_name}' não encontrado. Usando 'default_guard'.")
        active_scanners = OUTPUT_GUARDS_CONFIG["default_guard"]

    # Extrai ou gera metadata para observabilidade
    session_id = payload.session_id or request.headers.get("x-session-id") or secrets.token_hex(16)
    user_id = extract_user_id(request)

    resultado = await evaluate_output_with_guardrails(
        text_to_evaluate=model_text, 
        active_scanners=active_scanners, 
        session_id=session_id,
        user_id=user_id
    )
    
    if not resultado.allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Guardrails AI Output Policy Violation", "reason": resultado.reason}
        )
        
    return resultado
