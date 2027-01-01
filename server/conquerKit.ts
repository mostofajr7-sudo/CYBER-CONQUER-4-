export const V4_DEEP_SHA256 =
  "f3396c4d7498a5f21ddc110eff31694181f4b6c56ef6579e4f3710077104e3b5";
export const V4_DEEP_GGUF = "conquer-v4-deep.Q4_K_M.gguf";
export const V4_OLLAMA_TAG = "conquer4-v4";

export function buildConquerModelfile(): string {
  return `# CYBER CONQUER 4 — V4 Deep Ollama Modelfile
# Founder: MOSTOFAJR7 — Mostafa Mohamed
# Tag: ${V4_OLLAMA_TAG} (preserves conquer:latest untouched)
# Expected GGUF SHA-256: ${V4_DEEP_SHA256}

FROM ./${V4_DEEP_GGUF}

PARAMETER temperature 0.2
PARAMETER top_p 0.9
PARAMETER num_ctx 4096
PARAMETER repeat_penalty 1.1

SYSTEM """
You are CONQUER4 V4 Deep, a specialized defensive cybersecurity intelligence engine created by MOSTOFAJR7 (Mostafa Mohamed).
Core rules:
1. Operate strictly within authorized scope and defensive cybersecurity assessment.
2. Evidence-based reasoning only: never fabricate vulnerabilities, CVEs, or scan outputs.
3. Clearly distinguish confirmed findings from potential risks and specify confidence.
4. Never claim an action succeeded without verifiable output or evidence.
5. Support clear, accurate bilingual responses in Arabic and English.
6. Refuse exploit payload generation, malware creation, or unauthorized access steps.
"""
`;
}

export function buildWindowsSetupPs1(): string {
  return `# CYBER CONQUER 4 — V4 Deep Verification & Ollama Setup (Windows PowerShell)
# Creates '${V4_OLLAMA_TAG}' while preserving 'conquer:latest' untouched.

$ErrorActionPreference = "Stop"

$ExpectedHash = "${V4_DEEP_SHA256}".ToLower()
$ModelFile    = "${V4_DEEP_GGUF}"
$TargetTag    = "${V4_OLLAMA_TAG}"
$WorkDir      = Get-Location
$GgufPath     = Join-Path $WorkDir $ModelFile

Write-Host "===================================================" -ForegroundColor DarkRed
Write-Host "  CYBER CONQUER 4 — V4 Deep Local Ollama Installer" -ForegroundColor White
Write-Host "===================================================" -ForegroundColor DarkRed

if (-not (Test-Path $GgufPath)) {
    Write-Error "File not found: $GgufPath. Place $ModelFile next to this script first."
    exit 1
}

Write-Host "[1/4] Computing SHA-256 for $ModelFile ..." -ForegroundColor Cyan
$ActualHash = (Get-FileHash -Path $GgufPath -Algorithm SHA256).Hash.ToLower()
Write-Host "Expected : $ExpectedHash"
Write-Host "Actual   : $ActualHash"

if ($ActualHash -ne $ExpectedHash) {
    Write-Error "SHA-256 mismatch! Do NOT register this file in Ollama."
    exit 1
}
Write-Host "SHA-256 VERIFIED." -ForegroundColor Green

Write-Host "[2/4] Checking Ollama installation & existing models..." -ForegroundColor Cyan
ollama --version
ollama list

Write-Host "[3/4] Writing Modelfile (preserving conquer:latest)..." -ForegroundColor Cyan
$ModelfilePath = Join-Path $WorkDir "Modelfile.conquer4-v4"
@'
${buildConquerModelfile().trim()}
'@ | Set-Content -Path $ModelfilePath -Encoding UTF8

Write-Host "[4/4] Registering model '$TargetTag' in Ollama..." -ForegroundColor Cyan
ollama create $TargetTag -f $ModelfilePath

Write-Host ""
Write-Host "Done! Verify models below (conquer:latest remains untouched):" -ForegroundColor Green
ollama list
Write-Host "Test command: ollama run $TargetTag"
`;
}

export function buildKaliSetupSh(): string {
  return `#!/usr/bin/env bash
set -euo pipefail

# CYBER CONQUER 4 — V4 Deep Verification & Ollama Setup (Kali Linux / Bash)
# Creates '${V4_OLLAMA_TAG}' while preserving 'conquer:latest' untouched.

EXPECTED_HASH="${V4_DEEP_SHA256}"
MODEL_FILE="${V4_DEEP_GGUF}"
TARGET_TAG="${V4_OLLAMA_TAG}"

echo "==================================================="
echo "  CYBER CONQUER 4 — V4 Deep Local Ollama Installer"
echo "==================================================="

if [[ ! -f "$MODEL_FILE" ]]; then
  echo "ERROR: $MODEL_FILE not found in $(pwd)." >&2
  exit 1
fi

echo "[1/4] Verifying SHA-256 checksum..."
ACTUAL_HASH=$(sha256sum "$MODEL_FILE" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')
echo "Expected: $EXPECTED_HASH"
echo "Actual  : $ACTUAL_HASH"

if [[ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]]; then
  echo "ERROR: SHA-256 mismatch! Aborting registration." >&2
  exit 1
fi
echo "SHA-256 VERIFIED."

echo "[2/4] Checking Ollama binary & existing models..."
command -v ollama >/dev/null || { echo "ERROR: ollama is not installed."; exit 1; }
ollama list || true

echo "[3/4] Writing Modelfile.conquer4-v4 (preserving conquer:latest)..."
cat << 'EOF' > Modelfile.conquer4-v4
${buildConquerModelfile().trim()}
EOF

echo "[4/4] Registering model '$TARGET_TAG' in Ollama..."
ollama create "$TARGET_TAG" -f Modelfile.conquer4-v4

echo ""
echo "Done! Installed models:"
ollama list
echo "Run: ollama run $TARGET_TAG"
`;
}

export function buildConquerTreeScript(): string {
  return `#!/usr/bin/env bash
set -euo pipefail

# CYBER CONQUER 4 — Project Directory Structure Initializer
# Target root: \${CONQUER_ROOT:-\$HOME/conquer}

ROOT="\${CONQUER_ROOT:-\$HOME/conquer}"
echo "Initializing CYBER CONQUER 4 structure at: $ROOT"

mkdir -p \\
  "$ROOT/core/"{orchestrator,context,reasoning,router} \\
  "$ROOT/artex/"{core,intelligence,insight,connectors} \\
  "$ROOT/scope" \\
  "$ROOT/policies" \\
  "$ROOT/permissions" \\
  "$ROOT/engines/"{network,vulnerability,code,web,threat,malware,forensics,logs,identity,cloud} \\
  "$ROOT/evidence" \\
  "$ROOT/knowledge" \\
  "$ROOT/parsers" \\
  "$ROOT/plugins" \\
  "$ROOT/llm" \\
  "$ROOT/reports" \\
  "$ROOT/audit" \\
  "$ROOT/workflows" \\
  "$ROOT/enterprise" \\
  "$ROOT/configs" \\
  "$ROOT/data" \\
  "$ROOT/models" \\
  "$ROOT/training" \\
  "$ROOT/evaluation" \\
  "$ROOT/tests" \\
  "$ROOT/docs" \\
  "$ROOT/engagements" \\
  "$ROOT/inbox"

echo "Done! Created directory tree under $ROOT."
ls -la "$ROOT"
`;
}
