import { spawnSync } from "node:child_process";

export interface LocalToolStatus {
  id: string;
  name: string;
  binary: string;
  roleAr: string;
  installed: boolean;
  path: string | null;
  adapterAvailable: boolean;
  mode: "local_cli_detected" | "passive_adapter_only";
}

export interface ArtexProbeStatus {
  connected: boolean;
  endpoint: string;
  httpStatus: number | null;
  mode: "artex_connected" | "local_fallback";
  checkedAt: string;
  detail: string;
}

export interface BootstrapStatusSnapshot {
  checkedAt: string;
  environment: "kali_or_linux_local" | "cloud_preview_sandbox";
  nodeVersion: string;
  platform: string;
  tools: LocalToolStatus[];
  artex: ArtexProbeStatus;
  ollama: {
    connected: boolean;
    endpoint: string;
    detail: string;
  };
  honestyNote: string;
}

// Strict fixed allowlist — zero user input is ever passed to spawnSync.
const FIXED_TOOL_ALLOWLIST: Array<{
  id: string;
  name: string;
  binary: string;
  roleAr: string;
  adapterAvailable: boolean;
}> = [
  { id: "nmap", name: "Nmap", binary: "nmap", roleAr: "استطلاع الشبكة والمنافذ (استيراد XML/TXT)", adapterAvailable: true },
  { id: "nuclei", name: "Nuclei", binary: "nuclei", roleAr: "تحليل تقارير القوالب JSONL/TXT سلبياً", adapterAvailable: true },
  { id: "sqlmap", name: "SQLmap", binary: "sqlmap", roleAr: "تحليل تقارير CWE-89 مع تجريد الحمولات", adapterAvailable: true },
  { id: "metasploit", name: "Metasploit", binary: "msfconsole", roleAr: "تطبيع تقارير التقييم المصرح بها", adapterAvailable: true },
  { id: "hydra", name: "Hydra", binary: "hydra", roleAr: "تدقيق سياسات المصادقة مع إخفاء الأسرار", adapterAvailable: true },
  { id: "ffuf", name: "FFUF", binary: "ffuf", roleAr: "حصر المسارات الحساسة من تقارير JSON/TXT", adapterAvailable: true },
  { id: "semgrep", name: "Semgrep", binary: "semgrep", roleAr: "تحليل الكود الثابت (SAST) من تقارير JSON/TXT", adapterAvailable: true },
  { id: "trivy", name: "Trivy", binary: "trivy", roleAr: "فحص ثغرات الحاويات والحزم (SCA) من التقارير", adapterAvailable: true },
  { id: "nikto", name: "Nikto", binary: "nikto", roleAr: "تحليل تقارير خوادم الويب والترويسات سلبياً", adapterAvailable: true },
  { id: "ollama", name: "Ollama", binary: "ollama", roleAr: "تشغيل النماذج المحلية Air-Gapped", adapterAvailable: false },
  { id: "docker", name: "Docker", binary: "docker", roleAr: "عزل الحاويات والأدوات على Kali", adapterAvailable: false },
];

function checkBinaryExists(binary: string): string | null {
  try {
    const res = spawnSync("which", [binary], {
      shell: false,
      encoding: "utf8",
      timeout: 1500,
    });
    if (res.status === 0 && res.stdout.trim()) {
      return res.stdout.trim().split(/\r?\n/)[0] ?? null;
    }
    return null;
  } catch {
    return null;
  }
}

export async function probeArtexLocalHealth(): Promise<ArtexProbeStatus> {
  // Strictly pinned loopback address — never accepts arbitrary user URLs.
  const endpoint = "http://127.0.0.1:8787";
  const checkedAt = new Date().toISOString();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1400);
    const res = await fetch(`${endpoint}/health`, {
      method: "GET",
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return {
        connected: true,
        endpoint,
        httpStatus: res.status,
        mode: "artex_connected",
        checkedAt,
        detail: "تم اكتشاف خدمة ARTEX المحلية على 127.0.0.1:8787 بنجاح.",
      };
    }
    return {
      connected: false,
      endpoint,
      httpStatus: res.status,
      mode: "local_fallback",
      checkedAt,
      detail: `استجاب المنفذ 8787 بالحالة HTTP ${res.status} — تم تفعيل الوضع الاحتياطي المحلي تلقائياً.`,
    };
  } catch {
    return {
      connected: false,
      endpoint,
      httpStatus: null,
      mode: "local_fallback",
      checkedAt,
      detail:
        "خدمة ARTEX غير متاحة على 127.0.0.1:8787 في هذه البيئة؛ تعمل المنصة بكامل وظائفها عبر التخزين المحلي الدائم (Fallback).",
    };
  }
}

export async function probeOllamaLocal(): Promise<{
  connected: boolean;
  endpoint: string;
  detail: string;
}> {
  const endpoint = "http://127.0.0.1:11434";
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1400);
    const res = await fetch(`${endpoint}/api/tags`, {
      method: "GET",
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const json = (await res.json()) as { models?: Array<{ name?: string }> };
      const count = Array.isArray(json.models) ? json.models.length : 0;
      return {
        connected: true,
        endpoint,
        detail: `Ollama متصل محلياً (${count} نموذج جاهز).`,
      };
    }
    return {
      connected: false,
      endpoint,
      detail: `Ollama استجاب بالحالة HTTP ${res.status}.`,
    };
  } catch {
    return {
      connected: false,
      endpoint,
      detail: "Ollama غير نشط على 127.0.0.1:11434 حالياً (يعمل محلياً على جهاز Kali/Windows).",
    };
  }
}

export async function collectBootstrapStatus(): Promise<BootstrapStatusSnapshot> {
  const tools: LocalToolStatus[] = FIXED_TOOL_ALLOWLIST.map((item) => {
    const foundPath = checkBinaryExists(item.binary);
    return {
      ...item,
      installed: Boolean(foundPath),
      path: foundPath,
      mode: foundPath ? "local_cli_detected" : "passive_adapter_only",
    };
  });

  const [artex, ollama] = await Promise.all([
    probeArtexLocalHealth(),
    probeOllamaLocal(),
  ]);

  const anyToolInstalled = tools.some((t) => t.installed);
  return {
    checkedAt: new Date().toISOString(),
    environment: anyToolInstalled ? "kali_or_linux_local" : "cloud_preview_sandbox",
    nodeVersion: process.version,
    platform: process.platform,
    tools,
    artex,
    ollama,
    honestyNote:
      "تفحص هذه اللوحة توفر الأدوات المثبتة محلياً فقط دون تشغيل أي هجمات أو حمولات نشطة. في بيئة المعاينة السحابية تعمل كافة المحوّلات في وضع تحليل التقارير المستوردة (Passive Adapters).",
  };
}

export function generateBootstrapKaliScript(): string {
  return `#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CYBER CONQUER 4 — MOSTAFA CONTROL | Kali Linux Safe Bootstrap & Readiness Check
# Founder: MOSTOFAJR7 (Mostafa Mohamed)
# This script inspects tool paths, prepares .env from .env.example, and probes
# optional local services (Ollama 11434 & ARTEX 8787). It NEVER launches scans
# or active attacks against any target.
# ==============================================================================

echo "============================================================"
echo "  CYBER CONQUER 4 — MOSTAFA CONTROL | bootstrap_kali.sh"
echo "  Mode: Defensive Environment Check & Safe Local Wiring"
echo "============================================================"

# 1. Ensure persistent local store and watch-folder inbox exist
mkdir -p .conquer-data .conquer-inbox
echo "[OK] Persistent local store & report inbox ready: .conquer-data/ , .conquer-inbox/"

# 2. Prepare .env from .env.example if missing (no secrets hardcoded)
if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  chmod 600 .env
  echo "[OK] Created .env from .env.example (permissions 600). Add your keys there."
elif [ -f .env ]; then
  chmod 600 .env || true
  echo "[OK] Existing .env found (permissions set to 600)."
fi

# 3. Inspect installed tool paths (read-only discovery)
echo ""
echo "--- Tool Availability Check (Read-Only) ---"
TOOLS=(nmap nuclei semgrep trivy nikto sqlmap msfconsole hydra ffuf ollama docker)
for bin in "\${TOOLS[@]}"; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "  [FOUND]   $bin -> $(command -v "$bin")"
  else
    echo "  [MISSING] $bin (optional — passive adapter remains active)"
  fi
done

# 4. Probe optional Ollama local runtime (127.0.0.1:11434)
echo ""
echo "--- Optional Local AI & ARTEX Health Probes ---"
if curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  echo "  [ONLINE]  Ollama detected at http://127.0.0.1:11434"
else
  echo "  [OFFLINE] Ollama not responding on 127.0.0.1:11434 (optional)"
fi

# 5. Probe optional ARTEX service (127.0.0.1:8787) with automatic fallback
if curl -fsS --max-time 2 http://127.0.0.1:8787/health >/dev/null 2>&1; then
  echo "  [ONLINE]  ARTEX detected at http://127.0.0.1:8787"
else
  echo "  [FALLBACK] ARTEX not detected on 127.0.0.1:8787 — using local store (.conquer-data/)"
fi

# 6. Optional quick check for Node dependencies
echo ""
if command -v node >/dev/null 2>&1; then
  echo "[OK] Node.js: $(node -v)"
else
  echo "[WARN] Node.js is not installed. Install Node.js 20+ to run the platform."
fi

echo ""
echo "Bootstrap check finished. Start the local platform with:"
echo "  npm install && npm run dev"
echo "Then open http://127.0.0.1:3000 in your browser."
`;
}
