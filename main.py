from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
import logging

# Importa os contratos e a lógica que criamos
from guardrails_logic import (
    GuardrailInput, 
    GuardrailResponse, 
    evaluate_input_with_guardrails
)

# Configuração básica de log
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ==========================================
# 1. Configuração dos Conjuntos de Guards (Profiles)
# ==========================================
# Aqui você define quais scanners cada "guard_name" irá executar.
# O LiteLLM enviará o nome do guard no payload, e a API roteia para os scanners certos.
GUARDS_CONFIG = {
    "default_guard": ["S01", "S02"], # Básico: Injection e System Override
    "strict_financial_guard": ["S01", "S02", "S07", "S08", "S09"], # Inclui PII, Credenciais e Dados Confidenciais
    "content_moderation_guard": ["S06", "S10"], # Foco em NSFW e Off-topic
    "test_always_block_guard": ["S11"], # Guard de QA: bloqueia sempre para testes
    "full_paranoid_mode": ["S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10"] # Roda tudo
}

# ==========================================
# 2. Inicialização do FastAPI (Swagger)
# ==========================================
app = FastAPI(
    title="Mia Aguarde - API de Guardrails",
    description="API de validação de input (pre-call) para modelos de linguagem. Protege contra injeções, vazamentos e conteúdo nocivo.",
    version="1.0.0",
)

# ==========================================
# 3. Endpoints
# ==========================================
@app.get("/health", tags=["System"])
async def health_check():
    """Endpoint simples para verificar se a API está no ar (útil para Docker/Kubernetes/Azure)."""
    return {"status": "ok", "service": "mia_aguarde_guardrails"}

@app.post(
    "/guards/{guard_name}/validate", 
    response_model=GuardrailResponse, 
    tags=["Validation"],
    summary="Valida a entrada do usuário usando Guardrails AI"
)
async def validate_input(guard_name: str, payload: GuardrailInput):
    """
    Recebe o payload do LiteLLM, extrai o texto do usuário, 
    identifica qual conjunto de regras aplicar (guard_name via URL) e retorna a decisão.
    """
    logger.info(f"Requisição recebida para o guard (URL): {guard_name}")

    # 1. Extrai o texto da requisição (suporta formato padrão, llmOutput e prompt)
    user_text = ""
    if payload.llmOutput:
        user_text = payload.llmOutput
    elif payload.prompt:
        user_text = payload.prompt
    elif payload.text:
        user_text = payload.text
    elif payload.messages:
        # Pega a última mensagem do usuário para avaliar
        user_messages = [msg.content for msg in payload.messages if msg.role == "user"]
        if user_messages:
            user_text = user_messages[-1] # Avalia a interação mais recente

    if not user_text.strip():
        # Se não há texto do usuário, deixa passar (não há o que avaliar)
        return GuardrailResponse(allowed=True, reason="Input vazio ou sem mensagem do usuário.")

    # 2. Identifica quais scanners rodar com base no 'guard_name' recebido na URL
    requested_guard = guard_name
    active_scanners = GUARDS_CONFIG.get(requested_guard)

    if not active_scanners:
        logger.warning(f"Guard '{requested_guard}' não encontrado. Usando 'default_guard'.")
        active_scanners = GUARDS_CONFIG["default_guard"]

    # 3. Chama o motor de avaliação (que por sua vez chama o Guardrails AI e Langfuse)
    try:
        resultado = await evaluate_input_with_guardrails(
            user_input=user_text, 
            active_scanners=active_scanners
        )
        
        # FIX: Integração LiteLLM UI
        # O LiteLLM UI "fail-open" se não recebermos um erro HTTP claro no provider Guardrails AI
        if not resultado.allowed:
            # Ao retornar HTTPException 400, forçamos o LiteLLM a respeitar o bloqueio
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "Guardrails AI Policy Violation",
                    "reason": resultado.reason
                }
            )
            
        return resultado

    except HTTPException:
        raise
        
    except Exception as e:
        logger.error(f"Erro interno ao avaliar input: {e}")
        # Fail-Secure: Em caso de erro na infraestrutura da POC, bloqueamos a chamada para evitar riscos.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Erro interno no motor de Guardrails."
        )