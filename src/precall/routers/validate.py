from fastapi import APIRouter, HTTPException, status, Request
import logging
import secrets
from src.core.schemas.models import GuardrailInput, GuardrailResponse
from src.precall.services.evaluation import evaluate_input_with_guardrails

logger = logging.getLogger(__name__)

router = APIRouter()

INPUT_GUARDS_CONFIG = {
    "precall-default_guard": ["S01", "S02"], 
    "precall-strict_financial_guard": ["S01", "S02", "S07", "S08", "S09"],
    "precall-content_moderation_guard": ["S06", "S10"], 
    "precall-test_always_block_guard": ["S11"], 
    "precall-full_paranoid_mode": ["S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10"] 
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

@router.post("/{guard_name}/validate", response_model=GuardrailResponse, summary="Valida a entrada do usuário (PRE-CALL) usando Guardrails AI")
async def validate_input(guard_name: str, payload: GuardrailInput, request: Request):
    logger.info(f"[INPUT] Requisição recebida para o guard (URL): {guard_name}")

    user_text = ""
    if payload.prompt: user_text = payload.prompt
    elif payload.text: user_text = payload.text
    elif payload.llmOutput: user_text = payload.llmOutput
    elif payload.messages:
        user_messages = [msg.content for msg in payload.messages if msg.role == "user"]
        if user_messages: user_text = user_messages[-1] 

    if not user_text.strip():
        logger.warning(f"[PRE-CALL] Input vazio recebido: payload={payload.model_dump_json(exclude_none=True)}")
        return GuardrailResponse(allowed=True, reason="Input vazio ou sem mensagem do usuário.")
        
    logger.info(f"[PRE-CALL] Texto extraído para avaliação (tamanho: {len(user_text)}): {user_text[:100]}...")

    active_scanners = INPUT_GUARDS_CONFIG.get(guard_name)
    if not active_scanners:
        logger.warning(f"[INPUT] Guard '{guard_name}' não encontrado. Usando 'precall-default_guard'.")
        active_scanners = INPUT_GUARDS_CONFIG["precall-default_guard"]

    # Extrai ou gera metadata para observabilidade
    session_id = payload.session_id or request.headers.get("x-session-id") or secrets.token_hex(16)
    user_id = extract_user_id(request)

    resultado = await evaluate_input_with_guardrails(
        text_to_evaluate=user_text, 
        active_scanners=active_scanners, 
        session_id=session_id,
        user_id=user_id
    )
    
    if not resultado.allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "Guardrails AI Policy Violation", "reason": resultado.reason}
        )
        
    return resultado
