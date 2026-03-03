#!/usr/bin/env bash
set -euo pipefail

# Variáveis
ACR_LOGIN_SERVER="acrmialab.azurecr.io"
ACR_NAME="${ACR_LOGIN_SERVER%%.azurecr.io}"
IMAGE_NAME="miaguard" # Nome do Projeto (Docker/ACR exige repositório em minúsculas)
IMAGE_TAG="$(date +"%Y%m%d%H%M%S")" # Gera um timestamp para a tag
RESOURCE_GROUP="rg-mia-lab"
CONTAINER_APP_NAME="aca-mia-miaguard-lab-brazilsouth"
ENVIRONMENT_NAME="cae-mia-lab-brazilsouth"
IMAGE_NAME="$(echo "$IMAGE_NAME" | tr '[:upper:]' '[:lower:]')"
IMAGE_FULL_PATH="${ACR_LOGIN_SERVER}/${IMAGE_NAME}:${IMAGE_TAG}"
PORT="8080"

carregar_env_local() {
  if [[ -f ".env" ]]; then
    echo "Carregando variáveis do arquivo .env..."
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
  else
    echo "Aviso: arquivo .env não encontrado. Deploy seguirá sem aplicar env vars da aplicação."
  fi
}

aplicar_env_no_containerapp() {
  local env_args=()

  [[ -n "${LITELLM_API_KEY:-}" ]] && env_args+=("LITELLM_API_KEY=${LITELLM_API_KEY}")
  [[ -n "${LITELLM_API_BASE_URL:-}" ]] && env_args+=("LITELLM_API_BASE_URL=${LITELLM_API_BASE_URL}")
  [[ -n "${LITELLM_MODEL_NAME:-}" ]] && env_args+=("LITELLM_MODEL_NAME=${LITELLM_MODEL_NAME}")
  [[ -n "${LITELLM_API_VERSION:-}" ]] && env_args+=("LITELLM_API_VERSION=${LITELLM_API_VERSION}")
  [[ -n "${OPENAI_API_KEY:-}" ]] && env_args+=("OPENAI_API_KEY=${OPENAI_API_KEY}")
  [[ -n "${OPENAI_BASE_URL:-}" ]] && env_args+=("OPENAI_BASE_URL=${OPENAI_BASE_URL}")
  [[ -n "${LANGFUSE_SECRET_KEY:-}" ]] && env_args+=("LANGFUSE_SECRET_KEY=${LANGFUSE_SECRET_KEY}")
  [[ -n "${LANGFUSE_PUBLIC_KEY:-}" ]] && env_args+=("LANGFUSE_PUBLIC_KEY=${LANGFUSE_PUBLIC_KEY}")
  [[ -n "${LANGFUSE_HOST:-}" ]] && env_args+=("LANGFUSE_HOST=${LANGFUSE_HOST}")

  env_args+=("LANGFUSE_ENABLED=true")
  env_args+=("LITELLM_TIMEOUT_SECONDS=15")

  echo "Aplicando variáveis de ambiente no Container App..."
  az containerapp update \
    --name "$CONTAINER_APP_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --set-env-vars "${env_args[@]}"
  verificar_erro $? "Falha ao aplicar variáveis de ambiente no Container App"
}

verificar_erro() {
  local exit_code="$1"
  local mensagem="$2"
  if [[ "$exit_code" -ne 0 ]]; then
    echo "Erro ocorrido: ${mensagem}" >&2
    exit 1
  fi
}

configurar_registry_admin() {
  local acr_user
  local acr_pass

  echo "Configurando Container App com credenciais admin do ACR (fallback)..."
  acr_user="$(az acr credential show --name "$ACR_NAME" --query "username" -o tsv)"
  verificar_erro $? "Falha ao obter usuário admin do ACR"

  acr_pass="$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)"
  verificar_erro $? "Falha ao obter senha admin do ACR"

  az containerapp registry set \
    --name "$CONTAINER_APP_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --server "$ACR_LOGIN_SERVER" \
    --username "$acr_user" \
    --password "$acr_pass"
  verificar_erro $? "Falha ao configurar credenciais do registry no Container App"
}

# Fazer login no ACR
echo "Fazendo login no ACR ${ACR_LOGIN_SERVER}..."
carregar_env_local
az acr login --name "$ACR_NAME"
verificar_erro $? "Falha no login do ACR"

# Construir e enviar a imagem para o ACR
echo "Construindo e enviando a imagem para o ACR..."
az acr build --registry "$ACR_NAME" --image "${IMAGE_NAME}:${IMAGE_TAG}" .
verificar_erro $? "Falha ao construir/enviar imagem para o ACR"

# Verificar se o Container App já existe
echo "Verificando se o Container App '${CONTAINER_APP_NAME}' já existe..."
EXISTE="$(az containerapp show --name "$CONTAINER_APP_NAME" --resource-group "$RESOURCE_GROUP" --query "name" -o tsv 2>/dev/null || true)"

if [[ -z "$EXISTE" ]]; then
  echo "Container App não encontrado. Criando um novo com identidade gerenciada..."

  # Criar o Container App SEM imagem (evita erro de permissão no ACR)
  az containerapp create \
    --name "$CONTAINER_APP_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --environment "$ENVIRONMENT_NAME" \
    --target-port "$PORT" \
    --ingress external \
    --cpu 0.5 \
    --memory 1Gi \
    --min-replicas 1 \
    --max-replicas 3 \
    --registry-server "$ACR_LOGIN_SERVER" \
    --registry-identity system
  verificar_erro $? "Falha ao criar o Container App"

  # Obter a identidade gerenciada do Container App
  IDENTITY_ID="$(az containerapp show --name "$CONTAINER_APP_NAME" --resource-group "$RESOURCE_GROUP" --query "identity.principalId" -o tsv)"
  verificar_erro $? "Falha ao obter principalId da identidade gerenciada"

  # Obter o ID do ACR
  ACR_ID="$(az acr show --name "$ACR_NAME" --query "id" -o tsv)"
  verificar_erro $? "Falha ao obter ID do ACR"

  # Conceder a permissão "AcrPull" ao Container App
  echo "Concedendo permissão 'AcrPull' ao Container App..."
  set +e
  role_output="$(az role assignment create --assignee "$IDENTITY_ID" --role "AcrPull" --scope "$ACR_ID" 2>&1)"
  role_exit_code=$?
  set -e

  if [[ "$role_exit_code" -ne 0 ]]; then
    echo "Aviso: não foi possível atribuir AcrPull via RBAC."
    echo "$role_output"
    configurar_registry_admin
  else
    # Esperar um pouco para garantir que a permissão foi aplicada
    echo "Aguardando 30 segundos para aplicar permissões..."
    sleep 30
  fi

  # Atualizar o Container App para definir a imagem
  echo "Atualizando o Container App com a imagem correta..."
  az containerapp up \
    -n "$CONTAINER_APP_NAME" \
    -g "$RESOURCE_GROUP" \
    --image "$IMAGE_FULL_PATH" \
    --environment "$ENVIRONMENT_NAME" \
    --ingress external \
    --target-port "$PORT"
  verificar_erro $? "Falha ao atualizar Container App com imagem"
  aplicar_env_no_containerapp
else
  echo "Container App encontrado. Fazendo update da imagem..."

  configurar_registry_admin

  az containerapp up \
    -n "$CONTAINER_APP_NAME" \
    -g "$RESOURCE_GROUP" \
    --image "$IMAGE_FULL_PATH" \
    --environment "$ENVIRONMENT_NAME" \
    --ingress external \
    --target-port "$PORT"
  verificar_erro $? "Falha ao atualizar imagem do Container App"
  aplicar_env_no_containerapp
fi

echo "Deploy finalizado! Container App atualizado com a imagem: ${IMAGE_FULL_PATH}"
