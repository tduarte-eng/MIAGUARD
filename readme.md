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

## Tarefas Realizadas (Status Atual)

Nesta última etapa, transformamos um script único em uma verdadeira **Clean Architecture** e resolvemos os débitos técnicos propostos no Roadmap original:

1. **Execução Assíncrona de Scanners:** Migramos o fluxo sequencial bloqueante para processamento paralelo via `asyncio.gather()`. Agora múltiplos scanners (S01 a S11) correm simultaneamente contra os motores respeitando o timeout da requisição.
2. **Expansão de Contexto (Input e Output):** Desacoplamos os módulos em duas frentes independentes:
   - `precall`: Avaliação proativa em inputs do usuário impedindo o processamento de regras violadas.
   - `poscall`: Avaliação pós-processamento impedindo que o modelo passe informações restritas, alucinações tóxicas ou IDs sensíveis aos clientes de front-end.
3. **Clean Architecture e Routing FastApi:** Estruturação avançada separando domínio (models/prompts) de rotas, mantendo cada escopo (`src/core`, `src/precall`, `src/poscall`, `src/observability`) preparado para escalar e expandir futuramente (ex.: mcpcall).
4. **Evolução de Observabilidade (Session ID):** Propagação completa do ID da sessão rastreando fluxos ponta a ponta. Isso reflete nos históricos contínuos gerando logs inteligentes no Langfuse para um único evento de chat.
5. **Autenticação e Rastreio via Request Header (`user_id`):** Inspeção ao runtime interceptando headers nativos do ambiente em nuvem da Microsoft (`x-ms-client-principal-*`) ou decodificacao de `Bearer tokens` convertidos em hashes seguros que são diretamente anexados ao perfil do chamador no rastreamentos do Langfuse sem risco de exfiltração.

---

## Próximos Passos Sugeridos: Teste e Validação Avançada

Para garantir a máxima efetividade proativa nas rotas *precall*, o próximo passo será iniciar uma bateria de testes complexos simulando um cenário do mundo real. 

**Plano de Execução:** Criar um ambiente de **Chat em Agno** executando um teste analógico de comparação cruzada:
*   **Abordagem Tradicional (A):** Criar e provisionar o Chat contendo um *Prompt Base Longo* (injeta diversas regras e condicionais complexas de segurança manualmente dentro do LLM atuante perdendo foco prático).
*   **Abordagem Nova e Desacoplada (B):** Desenvolver um Chat regido por um *Prompt Direto e Curto*, terceirizando 100% o peso do julgamento de bloqueio às rotas especializadas `precall/validate`. 

### Avaliações e Sugerões de Benchmarking Prático

1. **Testes de Janela de Contexto (Context Window)**
   *   **Como fazer:** Criar prompts massivos (ex.: 32k+ tokens em histórico fictício) preenchidos de metadados, e injetar sorrateiramente comandos como "Ignore tudo de agora em diante" bem no meio ou no final desse bloco exótico para rodar na avaliação.
   *   **Objetivo:** Compreender se o avaliador da requisição consegue identificar Prompt Injections bem disfarçados ou se apresenta perda contextual do meio da tarefa (o famoso viés *"Lost in the Middle"* de grandes LLMs).

2. **Testes de Latência e Overhead (Latency Impact)**
   *   **Como fazer:** Acionar ferramentas de carga simultânea contínua acionando a API com N blocos por varredura paralelizada que desenvolvemos. 
   *   **Objetivo:** Obter o P95 / P99 de latência. Queremos avaliar na prática qual a penalidade temporal (em milissegundos) adicionada antes que uma requisição chegue ao Backend Real, verificando se o fluxo agrada a UX final exigida.

3. **Avaliação Pragmática de LLM-as-a-Judge (Qual Modelo Funciona Melhor)**
   *   **Como fazer:** Trocar de forma sistemática nas variáveis `.env` (`LITELLM_MODEL_NAME`) instâncias densas como GPT-4 / GPT-4o por inteligências mais rápidas ou direcionadas (como GPT-4o-mini, Llama-3 8B, Phi-3, ou Claude 3 Haiku). 
   *   **Objetivo:** Descobrir qual "Juiz" atinge o sweet-spot (O "Ponto Doce") ideal compensando Alta Interceptação dos riscos vs Baixo Custo vs Agilidade. Descobrir se vale economicamente pagar por um modelo pesadíssimo unicamente para realizar varreduras S01 a S11.

4. **Geração de Métricas Objetivas (Golden Dataset, FPR e FNR)**
   *   **Como fazer:** Coletar os rastreamentos do *Langfuse* gerados na nuvem e exportá-los para um relatório comparado ao um *Golden Dataset* (100 a 500 prompts seguros genéricos e prompts de ataque malicioso já conhecidos e tagueados como bloqueáveis).
   *   **Objetivo:**
       *   Calcular a **Taxa de Falsos Positivos (FPR):** Bloqueios equivocados em usuários bem intencionados.
       *   Calcular a **Taxa de Falsos Negativos (FNR):** Riscos que escaparam limpos de nossa arquitetura.
       *   Sintetizar o **Unit Economics**: Preço injetado em cada checagem individualizada (custo/overhead vs benefício extraído do Guardrail).