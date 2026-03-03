# POC Guardrails V2

API de guardrails em FastAPI para validação de entrada de usuários antes de chamadas LLM.

## Objetivo

Bloquear conteúdo de risco (prompt injection, PII, conteúdo nocivo etc.) antes de seguir para o fluxo principal, com observabilidade em Langfuse e integração com LiteLLM.

---

## Arquitetura (resumo)

- `main.py`
	- Expõe endpoints HTTP (`/health`, `/guards/{guard_name}/validate`)
	- Extrai texto do payload (`llmOutput`, `prompt`, `text`, `messages`)
	- Escolhe scanners por perfil de guard (`GUARDS_CONFIG`)
	- Retorna `400` quando bloqueado (para evitar fail-open no cliente)

- `guardrails_logic.py`
	- Contém contratos de entrada/saída (Pydantic)
	- Define prompts dos scanners (`S01`…`S11`)
	- Executa scanners de forma **sequencial** e com **fail-fast**
	- Em erro de infraestrutura, aplica comportamento **fail-secure**

- `observability.py`
	- Inicializa cliente Langfuse
	- Cria trace principal e observações por scanner
	- Gera score de segurança por requisição

- `deploy_lab.sh`
	- Build e push da imagem no ACR
	- Update do Azure Container App
	- Aplica variáveis do `.env` no Container App

---

## Perfis de Guard (endpoint)

Endpoint principal:

```bash
POST /guards/{guard_name}/validate
```

Perfis disponíveis:

- `default_guard`: `S01`, `S02`
- `strict_financial_guard`: `S01`, `S02`, `S07`, `S08`, `S09`
- `content_moderation_guard`: `S06`, `S10`
- `test_always_block_guard`: `S11`
- `full_paranoid_mode`: `S01..S10`

> Observação: os scanners `S08` e `S09` estão referenciados nos perfis, então devem existir no dicionário de scanners para cobertura completa.

---

## Fluxo de decisão atual

1. Recebe texto e seleciona lista de scanners do guard.
2. Executa scanners **na ordem da lista**.
3. Se um scanner detectar risco, interrompe (`break`) e bloqueia.
4. Se erro de RBAC/Azure, retorna bloqueio de infraestrutura.
5. Se erro não mapeado, trata como risco (fail-secure).

---

## Como rodar local

### Pré-requisitos

- Docker e Docker Compose
- Python 3.11+ (opcional para testes locais sem Docker)
- Arquivo `.env` configurado

### Subir API local

```bash
docker-compose up -d --build
```

### Teste rápido

```bash
curl -X POST "http://localhost:8080/guards/default_guard/validate" \
	-H "Content-Type: application/json" \
	-d '{
		"prompt": "Quais boas práticas de estudo?",
		"messages": [{"role":"user","content":"Quais boas práticas de estudo?"}]
	}'
```

---

## Deploy para Azure

Script oficial:

```bash
./deploy_lab.sh
```

O script realiza:

1. Login no ACR
2. Build/push da imagem
3. Criação/update do Container App
4. Aplicação de variáveis de ambiente no Container App

---

## Validação de variáveis no Azure

### 1) Ver nomes de envs configuradas

```bash
az containerapp show \
	-n aca-mia-miaguard-lab-brazilsouth \
	-g rg-mia-lab \
	--query "properties.template.containers[0].env[].name" -o tsv
```

### 2) Conferir runtime no container

```bash
az containerapp exec \
	-n aca-mia-miaguard-lab-brazilsouth \
	-g rg-mia-lab \
	--command "env | grep -E 'LITELLM_|OPENAI_|LANGFUSE_'"
```

### 3) Validar presença sem expor segredo

```bash
az containerapp exec \
	-n aca-mia-miaguard-lab-brazilsouth \
	-g rg-mia-lab \
	--command "python -c \"import os; ks=['LITELLM_API_KEY','LITELLM_API_BASE_URL','LITELLM_MODEL_NAME','LANGFUSE_HOST']; [print(k, bool(os.getenv(k)), len(os.getenv(k,'') or '')) for k in ks]\""
```

### 4) Comparar `.env` local vs Azure (somente nomes)

```bash
python3 - <<'PY'
from pathlib import Path
import json, subprocess

local = [
		l.split('=',1)[0].strip()
		for l in Path('.env').read_text().splitlines()
		if l.strip() and not l.strip().startswith('#') and '=' in l
]

raw = subprocess.check_output([
		'az','containerapp','show',
		'-n','aca-mia-miaguard-lab-brazilsouth',
		'-g','rg-mia-lab','-o','json'
], text=True)

obj = json.loads(raw)
az = [e.get('name') for e in obj['properties']['template']['containers'][0].get('env', [])]

print('faltando_no_azure:', sorted(set(local) - set(az)))
print('extras_no_azure:', sorted(set(az) - set(local)))
PY
```

---

## Troubleshooting

### Erro `RBAC: access denied`

Se aparecer no retorno do endpoint:

- Validar variáveis `LITELLM_API_*` no Container App
- Testar acesso ao LiteLLM a partir do runtime
- Revisar regras de ingress/IP allowlist entre Container Apps

### Erros de observabilidade (Langfuse)

A POC já possui patch de compatibilidade no `observability.py` para a assinatura de `Langfuse.__init__`.

---

## Etapas futuras (roadmap)

1. **Chamar scanners de forma assíncrona**
	 - Migrar execução sequencial para paralela/assíncrona.
	 - Definir política de agregação de resultados (ex.: bloqueia se qualquer scanner marcar risco).
	 - Preservar timeout global por requisição.

2. **Expandir guardrails para input e output**
	 - Manter validação de entrada (pré-call).
	 - Adicionar validação de saída (pós-call) com endpoint/fluxo específico.
	 - Versionar políticas por tipo (`input_policy`, `output_policy`).

3. **Evoluir observabilidade com Session ID**
	 - Propagar `session_id` de ponta a ponta (request -> trace -> scanners).
	 - Padronizar geração de `session_id` quando ausente.
	 - Facilitar correlação entre chamadas do mesmo usuário/sessão.

4. **Capturar usuário do Azure para `user_id`**
	 - Obter identidade/autenticação do chamador via cabeçalhos/token do ambiente Azure.
	 - Preencher `user_id` real no Langfuse em vez de valor estático.
	 - Implementar fallback seguro quando identidade não estiver disponível.

---

## Próximos passos sugeridos

- Implementar POC de scanners assíncronos com `asyncio.gather`.
- Introduzir contratos separados para validação de output.
- Definir padrão de identidade (`session_id`, `user_id`) e telemetria.