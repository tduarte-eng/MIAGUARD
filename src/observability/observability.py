import os
import secrets
import logging
from dotenv import load_dotenv

load_dotenv()

# ==========================================
# PATCH DE COMPATIBILIDADE LANGFUSE / LITELLM
# ==========================================
try:
    import langfuse
    _original_init = langfuse.Langfuse.__init__
    def patched_init(self, *args, **kwargs):
        if "sdk_integration" in kwargs:
            kwargs.pop("sdk_integration")
        _original_init(self, *args, **kwargs)
    langfuse.Langfuse.__init__ = patched_init
    print("Patch de compatibilidade aplicado no Langfuse.")
except ImportError:
    pass

from langfuse import Langfuse
import litellm

logger = logging.getLogger(__name__)

# Desativa callbacks automáticos do litellm para não duplicar logs
litellm.success_callback = [] 
litellm.failure_callback = []

class GuardrailsObservability:
    def __init__(self):
        self.enabled = os.getenv("LANGFUSE_ENABLED", "false").lower() == "true"
        self.client = None
        
        if self.enabled:
            print("Inicializando cliente Langfuse para observabilidade...")
            self.client = Langfuse(
                public_key=os.getenv("LANGFUSE_PUBLIC_KEY"),
                secret_key=os.getenv("LANGFUSE_SECRET_KEY"),
                host=os.getenv("LANGFUSE_HOST")
            )

    def start_evaluation_trace(self, session_id: str = None, user_id: str = None):
        """Inicia um trace principal para a requisição inteira."""
        if not self.enabled or not self.client:
            return None

        trace_session = session_id or secrets.token_hex(16)
        trace_user = user_id or "sistema_interno"

        trace_method = getattr(self.client, "trace", None)
        if not callable(trace_method):
            logger.warning("Langfuse SDK sem método 'trace'; observabilidade será ignorada para evitar falha do guardrail.")
            return None

        trace = trace_method(
            name="mia_aguarde_evaluation",
            user_id=trace_user,
            session_id=trace_session,
            metadata={"env": os.getenv("ENVIRONMENT", "dev")},
            tags=["guardrails", "pre_call"]
        )
        
        # Compatibilidade de atualização do trace
        if hasattr(trace, "update_trace"):
            trace.update_trace(session_id=trace_session, user_id=trace_user, tags=["guardrails", "pre_call"])
        elif hasattr(trace, "trace") and hasattr(trace.trace, "update"):
            trace.trace.update(session_id=trace_session, user_id=trace_user, tags=["guardrails", "pre_call"])
        else:
            trace.update(metadata={"session_id": trace_session, "user_id": trace_user})

        return trace

    def start_scanner_generation(self, trace, scanner_id: str, model_name: str, messages: list):
        """Cria um registro (generation) específico para a chamada de um scanner."""
        if not self.enabled or not trace:
            return None

        start_obs_method = getattr(trace, "start_observation", None)
        
        if start_obs_method:
            return start_obs_method(
                name=f"scanner_{scanner_id}",
                as_type="generation",
                model=model_name,
                input=messages
            )
        else:
            gen_method = getattr(trace, "start_generation", getattr(trace, "generation", None))
            if not callable(gen_method):
                return None
            return gen_method(
                name=f"scanner_{scanner_id}",
                model=model_name,
                input=messages
            )

    def finalize_scanner_generation(self, generation, is_risk: bool, output_str: str, error: str = None):
        """Encerra o registro do scanner específico."""
        if not self.enabled or not generation:
            return

        level = "ERROR" if error else ("WARNING" if is_risk else "DEFAULT")
        status_msg = error if error else ("Risco Detectado" if is_risk else "Seguro")

        if hasattr(generation, "update"):
            generation.update(output=output_str, level=level, status_message=status_msg)
            generation.end()
        else:
            generation.end(output=output_str, level=level, status_message=status_msg)

    def finalize_evaluation_trace(self, trace, is_allowed: bool, triggered_scanners: list):
        """Encerra o trace principal e aplica o score baseado no bloqueio."""
        if not self.enabled or not trace:
            return

        # Lógica de Score: 1.0 para requisições seguras, 0.0 para requisições bloqueadas
        score_value = 1 if is_allowed else 0
        comment = "Requisição Segura" if is_allowed else f"Bloqueado pelos scanners: {[s.scanner_id for s in triggered_scanners]}"

        # Aplica o score
        if hasattr(trace, "score"):
            trace.score(name="safety_score", value=score_value, comment=comment)
        elif hasattr(trace, "trace") and hasattr(trace.trace, "score"):
            trace.trace.score(name="safety_score", value=score_value, comment=comment)

        trace.end()
        self.client.flush()