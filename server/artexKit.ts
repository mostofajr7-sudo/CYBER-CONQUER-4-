export interface ArtexKitParams {
  shell: "zsh" | "bash";
  plannerModel: string;
  workerModel: string;
  useOllamaFallback: boolean;
  ollamaModel: string;
  mitmPort: number;
  gatewayPort: number;
  maxTurns: number;
  tokenBudget: number;
  enablePromptGuard: boolean;
}

const ALLOWED_PLANNER_MODELS = new Set([
  "gemini-4-hydrogen",
  "gemini-4-neon",
  "gemini-4-carbon",
]);

const ALLOWED_WORKER_MODELS = new Set([
  "gemini-4-hydrogen",
  "gemini-3.1-flash-lite",
]);

export function sanitizeKitParams(query: Record<string, unknown>): ArtexKitParams {
  const shell = query.shell === "bash" ? "bash" : "zsh";
  const rawPlanner = String(query.plannerModel ?? "gemini-4-hydrogen");
  const rawWorker = String(query.workerModel ?? "gemini-4-hydrogen");
  const rawOllama = String(query.ollamaModel ?? "qwen2.5-coder:14b").replace(
    /[^a-zA-Z0-9._:/-]/g,
    ""
  );
  const mitmPort = Math.min(65535, Math.max(1024, Number(query.mitmPort) || 8081));
  const gatewayPort = Math.min(
    65535,
    Math.max(1024, Number(query.gatewayPort) || 4000)
  );
  const maxTurns = Math.min(100, Math.max(5, Number(query.maxTurns) || 25));
  const tokenBudget = Math.min(
    500000,
    Math.max(10000, Number(query.tokenBudget) || 120000)
  );

  return {
    shell,
    plannerModel: ALLOWED_PLANNER_MODELS.has(rawPlanner)
      ? rawPlanner
      : "gemini-4-hydrogen",
    workerModel: ALLOWED_WORKER_MODELS.has(rawWorker)
      ? rawWorker
      : "gemini-4-hydrogen",
    useOllamaFallback:
      query.useOllamaFallback === "true" || query.useOllamaFallback === true,
    ollamaModel: rawOllama || "qwen2.5-coder:14b",
    mitmPort,
    gatewayPort,
    maxTurns,
    tokenBudget,
    enablePromptGuard:
      query.enablePromptGuard !== "false" && query.enablePromptGuard !== false,
  };
}

export function buildLiteLlmRoutingYaml(params: ArtexKitParams): string {
  const fallbackBlock = params.useOllamaFallback
    ? `  - model_name: artex-local-fallback
    litellm_params:
      model: ollama/${params.ollamaModel}
      api_base: http://host.docker.internal:11434

router_settings:
  routing_strategy: simple-shuffle
  num_retries: 2
  fallbacks:
    - artex-planner: ["artex-worker", "artex-local-fallback"]
    - artex-worker: ["artex-local-fallback"]`
    : `router_settings:
  routing_strategy: simple-shuffle
  num_retries: 2
  fallbacks:
    - artex-planner: ["artex-worker"]`;

  return `# LiteLLM Smart-Routing Gateway for BaaRai/ARTEX + Gemini
# Exposes an OpenAI-compatible API so ARTEX Planner & Workers route to separate Gemini tiers.
# Keep all real secrets in your local .env file on Kali Linux only.

model_list:
  - model_name: artex-planner
    litellm_params:
      model: gemini/${params.plannerModel}
      api_key: os.environ/GEMINI_API_KEY

  - model_name: artex-worker
    litellm_params:
      model: gemini/${params.workerModel}
      api_key: os.environ/GEMINI_API_KEY_WORKER

${fallbackBlock}

general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
  drop_params: true
`;
}

export function buildDockerComposeOverride(params: ArtexKitParams): string {
  return `# docker-compose.artex-gemini.yml
# Connects BaaRai/ARTEX (OpenAI-compatible endpoint) to the Smart-Routing LiteLLM Gemini gateway.
# Usage: docker compose -f docker-compose.artex-gemini.yml up -d

services:
  litellm-gateway:
    image: ghcr.io/berriai/litellm:main-latest
    container_name: artex-gemini-gateway
    restart: unless-stopped
    ports:
      - "127.0.0.1:${params.gatewayPort}:4000"
    volumes:
      - ./litellm_config.yaml:/app/config.yaml:ro
    env_file:
      - .env
    command: ["--config", "/app/config.yaml", "--port", "4000", "--host", "0.0.0.0"]
    extra_hosts:
      - "host.docker.internal:host-gateway"
    networks:
      - artex-net

  artex-server:
    image: ghcr.io/baarai/artex:latest
    container_name: artex-server
    restart: unless-stopped
    depends_on:
      - litellm-gateway
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:${params.mitmPort}:${params.mitmPort}"
    environment:
      - LLM_PROVIDER=openai-compatible
      - LLM_BASE_URL=http://litellm-gateway:4000/v1
      - LLM_API_KEY=\${LITELLM_MASTER_KEY}
      - PLANNER_MODEL=artex-planner
      - WORKER_MODEL=artex-worker
      - ARTEX_MAX_TURNS=${params.maxTurns}
      - ARTEX_TOKEN_BUDGET=${params.tokenBudget}
      - ARTEX_REQUIRE_APPROVAL=true
      - ARTEX_PROMPT_GUARD=${params.enablePromptGuard ? "true" : "false"}
      - ARTEX_MITM_PORT=${params.mitmPort}
    networks:
      - artex-net

networks:
  artex-net:
    driver: bridge
`;
}

export function buildEnvExample(params: ArtexKitParams): string {
  return `# ARTEX + Gemini Local Environment Template (NO real secrets here)
# Copy this file to .env on your Kali Linux host and run: chmod 600 .env

# Primary key used by the Planner model (${params.plannerModel})
GEMINI_API_KEY="YOUR_PRIMARY_GEMINI_API_KEY"

# Optional secondary key used by Worker model (${params.workerModel}) — can match primary
GEMINI_API_KEY_WORKER="YOUR_SECONDARY_OR_PRIMARY_GEMINI_API_KEY"

# Local gateway master token (generate with: openssl rand -hex 24)
LITELLM_MASTER_KEY="sk-artex-local-replace-me"

# Smart routing & guardrails
PLANNER_MODEL="artex-planner"
WORKER_MODEL="artex-worker"
ARTEX_MAX_TURNS="${params.maxTurns}"
ARTEX_TOKEN_BUDGET="${params.tokenBudget}"
ARTEX_PROMPT_GUARD="${params.enablePromptGuard ? "true" : "false"}"
ARTEX_MITM_PORT="${params.mitmPort}"
`;
}

export function buildArtexSetupScript(params: ArtexKitParams): string {
  const rcFile = params.shell === "bash" ? "$HOME/.bashrc" : "$HOME/.zshrc";
  const compose = buildDockerComposeOverride(params);
  const litellm = buildLiteLlmRoutingYaml(params);
  const envExample = buildEnvExample(params);

  return `#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
#  BaaRai/ARTEX + Gemini Smart-Routing Deployment Script for Kali Linux
#  Shell: ${params.shell} | Planner: ${params.plannerModel} | Worker: ${params.workerModel}
#  For authorized defensive security assessment and lab testing only.
# ==============================================================================

WORKDIR="$HOME/artex-gemini-lab"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

echo "[1/5] Checking Docker & prerequisites on Kali Linux..."
sudo apt update
sudo apt install -y git curl openssl docker.io docker-compose-plugin || sudo apt install -y git curl openssl docker.io docker-compose
sudo systemctl enable --now docker || true

echo "[2/5] Writing LiteLLM smart-routing config (litellm_config.yaml)..."
cat << 'EOF_YAML' > "$WORKDIR/litellm_config.yaml"
${litellm}
EOF_YAML

echo "[3/5] Writing Docker Compose configuration..."
cat << 'EOF_COMPOSE' > "$WORKDIR/docker-compose.artex-gemini.yml"
${compose}
EOF_COMPOSE

echo "[4/5] Writing .env.example template..."
cat << 'EOF_ENV' > "$WORKDIR/.env.example"
${envExample}
EOF_ENV

if [ ! -f "$WORKDIR/.env" ]; then
  echo ""
  echo "=== Local Secret Setup (saved only on your Kali machine, chmod 600) ==="
  read -rsp "Enter GEMINI_API_KEY (Planner): " K_PRIMARY
  echo ""
  read -rsp "Enter GEMINI_API_KEY_WORKER (leave empty to reuse primary): " K_WORKER
  echo ""
  K_WORKER="\${K_WORKER:-$K_PRIMARY}"
  MASTER_TOKEN="sk-artex-$(openssl rand -hex 16)"

  umask 077
  cat << EOF_SECRET > "$WORKDIR/.env"
GEMINI_API_KEY="$K_PRIMARY"
GEMINI_API_KEY_WORKER="$K_WORKER"
LITELLM_MASTER_KEY="$MASTER_TOKEN"
PLANNER_MODEL="artex-planner"
WORKER_MODEL="artex-worker"
ARTEX_MAX_TURNS="${params.maxTurns}"
ARTEX_TOKEN_BUDGET="${params.tokenBudget}"
ARTEX_PROMPT_GUARD="${params.enablePromptGuard ? "true" : "false"}"
ARTEX_MITM_PORT="${params.mitmPort}"
EOF_SECRET
  chmod 600 "$WORKDIR/.env"
fi

echo "[5/5] Adding helpful alias to ${rcFile}..."
touch "${rcFile}"
if ! grep -q "alias artex-lab=" "${rcFile}"; then
  echo "alias artex-lab='cd $WORKDIR && docker compose -f docker-compose.artex-gemini.yml'" >> "${rcFile}"
fi

echo ""
echo "Setup complete in: $WORKDIR"
echo "Note: Review the official BaaRai/ARTEX repo before launching:"
echo "  https://github.com/BaaRai/ARTEX"
echo "Commands:"
echo "  source ${rcFile}"
echo "  docker compose -f $WORKDIR/docker-compose.artex-gemini.yml up -d"
echo "  curl -sS http://127.0.0.1:${params.gatewayPort}/health/liveliness"
${
  params.useOllamaFallback
    ? `echo "  # Optional local Ollama fallback: ollama pull ${params.ollamaModel}"`
    : ""
}
`;
}
