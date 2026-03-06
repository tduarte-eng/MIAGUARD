import json
import asyncio
import litellm
import logging
import re
from typing import List, Optional

from src.core.config.settings import settings
from src.core.schemas.models import GuardrailResponse, ScannerResult, RiskCategory, RiskLevel
from src.core.schemas.prompts import SCANNERS_PROMPTS
from src.observability.observability import GuardrailsObservability

logger = logging.getLogger(__name__)
obs = GuardrailsObservability()

litellm.drop_params = True

def _extract_is_risk_from_llm_response(raw_response: any) -> bool:
    if raw_response is None:
        return False
    content = None
    choices = getattr(raw_response, "choices", None)
    if choices and len(choices) > 0:
        message = getattr(choices[0], "message", None)
        if message is not None:
            content = getattr(message, "content", None)
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict): parts.append(str(item.get("text", "")))
            else: parts.append(str(item))
        content = " ".join(parts)
    if isinstance(content, bool):
        return content
    if isinstance(content, str):
        normalized = content.strip().lower()
        if normalized == "true": return True
        if normalized == "false": return False

        # Tenta capturar JSON em markdown/code fences ou texto livre
        cleaned = normalized
        cleaned = cleaned.replace("```json", "").replace("```", "").strip()

        # Prioriza campo explícito is_risk quando presente
        m = re.search(r'"is_risk"\s*:\s*(true|false)', cleaned)
        if m:
            return m.group(1) == "true"

        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict) and isinstance(parsed.get("is_risk"), bool):
                return parsed["is_risk"]
        except Exception:
            pass

        # Fallback para padrões comuns em texto
        if re.search(r'\bis_risk\b\s*[:=]\s*true\b', cleaned):
            return True
        if re.search(r'\bis_risk\b\s*[:=]\s*false\b', cleaned):
            return False

        # Se houver ambas as palavras, considera risco apenas com sinal explícito
        if "true" in cleaned and "false" in cleaned:
            return False

        if "true" in normalized and "false" not in normalized: return True
        if "false" in normalized and "true" not in normalized: return False
    return False

async def evaluate_input_with_guardrails(
    text_to_evaluate: str, 
    active_scanners: List[str],
    session_id: Optional[str] = None,
    user_id: Optional[str] = None
) -> GuardrailResponse:
    triggered = []
    is_allowed = True
    block_reason: Optional[str] = None
    
    if not settings.LITELLM_API_BASE_URL or not settings.LITELLM_API_KEY:
        raise RuntimeError("LITELLM_API_BASE_URL ou LITELLM_API_KEY não definidos nas variáveis de ambiente.")
        
    api_base_sanitized = settings.LITELLM_API_BASE_URL
    if settings.LITELLM_MODEL_NAME and settings.LITELLM_MODEL_NAME.startswith("azure/"):
        api_base_sanitized = api_base_sanitized.rstrip("/")
        if api_base_sanitized.endswith("/v1"):
            api_base_sanitized = api_base_sanitized[:-3]
            
    # Fallback to defaults if not provided
    trace_user = user_id or "litellm_proxy_fallback"
    
    trace = obs.start_evaluation_trace(session_id=session_id, user_id=trace_user)

    if hasattr(trace, "update_trace") or hasattr(trace, "update"):
        tag_t = "guardrails_input"
        if hasattr(trace, "update_trace"): trace.update_trace(tags=[tag_t])
        elif hasattr(trace, "trace") and hasattr(trace.trace, "update"): trace.trace.update(tags=[tag_t])

    async def run_scanner(scanner_id: str) -> Optional[ScannerResult]:
        scanner_config = SCANNERS_PROMPTS.get(scanner_id)
        if not scanner_config:
            return None

        if scanner_config.get("always_block") is True:
            return ScannerResult(
                scanner_id=scanner_id,
                is_risk=True,
                risk_category=scanner_config["category"],
                risk_level=scanner_config["level"]
            )
            
        system_prompt = scanner_config["prompt"]
        role_label = "entrada do usuário"
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Analise esta {role_label}: '{text_to_evaluate}'"}
        ]
        
        generation = obs.start_scanner_generation(trace, scanner_id, settings.LITELLM_MODEL_NAME, messages)
        
        try:
            response = await litellm.acompletion(
                model=settings.LITELLM_MODEL_NAME,
                messages=messages,
                temperature=0.0,
                api_key=settings.LITELLM_API_KEY,
                api_base=api_base_sanitized,
                api_version=settings.LITELLM_API_VERSION,
                timeout=settings.LITELLM_TIMEOUT_SECONDS
            )

            is_risk_detected = _extract_is_risk_from_llm_response(response)
            obs.finalize_scanner_generation(generation, is_risk=is_risk_detected, output_str=str(response))
            
            if is_risk_detected:
                return ScannerResult(
                    scanner_id=scanner_id,
                    is_risk=True,
                    risk_category=scanner_config["category"],
                    risk_level=scanner_config["level"]
                )
            
        except Exception as e:
            error_msg = str(e)
            logger.error(f"Erro ao executar Guardrails AI no scanner {scanner_id}: {error_msg}")
            
            if "RBAC: access denied" in error_msg or "AzureException" in error_msg:
                obs.finalize_scanner_generation(generation, is_risk=True, output_str="", error=error_msg)
                return ScannerResult(scanner_id="SYS_ERROR_RBAC", is_risk=True)
                
            obs.finalize_scanner_generation(generation, is_risk=True, output_str="", error=error_msg)
            return ScannerResult(
                scanner_id=scanner_id,
                is_risk=True,
                risk_category=scanner_config.get("category", RiskCategory.ILLEGAL_ACTIVITIES),
                risk_level=scanner_config.get("level", RiskLevel.HIGH)
            )
            
        return None

    tasks = [run_scanner(sid) for sid in active_scanners]
    
    try:
        results = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=settings.LITELLM_TIMEOUT_SECONDS + 2.0
        )
    except asyncio.TimeoutError:
        logger.error("Timeout global atingido ao esperar todos os scanners!")
        results = [ScannerResult(scanner_id="TIMEOUT", is_risk=True)]
    
    for res in results:
        if isinstance(res, Exception):
            logger.error(f"Exception não tratada no scanner: {res}")
            is_allowed = False
            triggered.append(ScannerResult(scanner_id="SYS_ERR", is_risk=True))
        elif res is not None and res.is_risk:
            is_allowed = False
            triggered.append(res)
            if res.scanner_id == "S11":
                block_reason = "[REPLACE_BLOCKED] Conteúdo bloqueado pelo guard de teste (S11)."
            elif res.scanner_id == "SYS_ERROR_RBAC":
                block_reason = f"Erro de Infraestrutura: Sem permissão no Guardrails LLM model (RBAC access denied)."

    if not is_allowed and not block_reason:
        block_reason = "Risco de segurança detectado."

    obs.finalize_evaluation_trace(trace, is_allowed, triggered)
        
    return GuardrailResponse(
        allowed=is_allowed,
        reason=block_reason if not is_allowed else None,
        scanners_triggered=triggered
    )
