import { Download, ExternalLink, Layers, ShieldCheck } from "lucide-react";
import type { ArtexKitConfig } from "../types/artex";
import { CodeBlock } from "./CodeBlock";

interface ArtexKitViewProps {
  config: ArtexKitConfig;
  onChange: (next: ArtexKitConfig) => void;
}

export function buildKitQuery(config: ArtexKitConfig): string {
  const params = new URLSearchParams({
    shell: config.shell,
    plannerModel: config.plannerModel,
    workerModel: config.workerModel,
    useOllamaFallback: String(config.useOllamaFallback),
    ollamaModel: config.ollamaModel,
    mitmPort: String(config.mitmPort),
    gatewayPort: String(config.gatewayPort),
    maxTurns: String(config.maxTurns),
    tokenBudget: String(config.tokenBudget),
    enablePromptGuard: String(config.enablePromptGuard),
  });
  return params.toString();
}

export function ArtexKitView({ config, onChange }: ArtexKitViewProps) {
  const qs = buildKitQuery(config);
  const rcFile = config.shell === "bash" ? "~/.bashrc" : "~/.zshrc";

  const quickRunBlock = `cd ~/Downloads
chmod +x artex-kali-setup.sh
./artex-kali-setup.sh

# بعد انتهاء الإعداد وتحميل المتغيرات:
source ${rcFile}
cd ~/artex-gemini-lab
docker compose -f docker-compose.artex-gemini.yml up -d

# التحقق من عمل بوابة التوجيه الذكي (Smart-Routing Gateway):
curl -sS http://127.0.0.1:${config.gatewayPort}/health/liveliness`;

  const routingPreview = `# Smart Routing Configuration Preview
model_list:
  - model_name: artex-planner   -> gemini/${config.plannerModel}
  - model_name: artex-worker    -> gemini/${config.workerModel}${
    config.useOllamaFallback
      ? `\n  - model_name: artex-local     -> ollama/${config.ollamaModel}`
      : ""
  }

guardrails:
  ARTEX_REQUIRE_APPROVAL: true
  ARTEX_PROMPT_GUARD: ${config.enablePromptGuard}
  ARTEX_MAX_TURNS: ${config.maxTurns}
  ARTEX_TOKEN_BUDGET: ${config.tokenBudget}
  ARTEX_MITM_PORT: ${config.mitmPort}`;

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Overview & Downloads */}
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/60 p-6 space-y-5 flex flex-col justify-between">
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs text-sky-400">
              <Layers className="w-4 h-4 shrink-0" />
              <span>BaaRai/ARTEX · LiteLLM Smart-Routing · Docker on Kali</span>
            </div>
            <h1 className="text-2xl font-bold text-white leading-tight">
              حزمة تشغيل ARTEX مع Gemini على نظام Kali Linux
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              تجهز هذه الحزمة بوابة توجيه ذكي متوافقة مع OpenAI لربط منصة{" "}
              <a
                href="https://github.com/BaaRai/ARTEX"
                target="_blank"
                rel="noopener noreferrer"
                className="text-sky-300 hover:text-sky-200 inline-flex items-center gap-1 underline underline-offset-4"
                dir="ltr"
              >
                BaaRai/ARTEX
                <ExternalLink className="w-3 h-3" />
              </a>{" "}
              بنموذجين مختلفين من Gemini: نموذج متقدم لوكيل التخطيط (Planner)
              ونموذج سريع ومنخفض التكلفة لوكلاء التنفيذ (Workers)، مع خيار
              احتياطي محلي عبر Ollama.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
            <a
              href={`/api/artex/download-kit?kind=script&${qs}`}
              download="artex-kali-setup.sh"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4" />
              <span>تحميل artex-kali-setup.sh</span>
            </a>

            <a
              href={`/api/artex/download-kit?kind=compose&${qs}`}
              download="docker-compose.artex-gemini.yml"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4 text-sky-400" />
              <span>تحميل docker-compose.yml</span>
            </a>

            <a
              href={`/api/artex/download-kit?kind=routing&${qs}`}
              download="litellm_config.yaml"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4 text-sky-400" />
              <span>تحميل litellm_config.yaml</span>
            </a>

            <a
              href={`/api/artex/download-kit?kind=env&${qs}`}
              download=".env.example"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4 text-sky-400" />
              <span>تحميل قالب .env.example</span>
            </a>
          </div>

          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-950/70 text-xs text-slate-300 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>
              لا تحتوي ملفات الحزمة على أي مفاتيح API حقيقية. عند تشغيل{" "}
              <span className="font-mono text-slate-100" dir="ltr">
                artex-kali-setup.sh
              </span>{" "}
              على جهاز كالي سيطلب منك إدخال مفاتيحك محلياً ويحفظها في{" "}
              <span className="font-mono text-slate-100" dir="ltr">
                ~/artex-gemini-lab/.env
              </span>{" "}
              بصلاحيات <span className="font-mono text-slate-100">600</span>.
            </span>
          </div>
        </div>

        {/* Right: Smart Routing Configurator */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/60 p-6 space-y-4">
          <h2 className="text-base font-semibold text-white">
            تخصيص التوجيه الذكي والحدود
          </h2>

          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              طرفية كالي (Shell)
            </label>
            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
              <button
                type="button"
                onClick={() => onChange({ ...config, shell: "zsh" })}
                className={`py-2 rounded-md text-xs font-medium cursor-pointer ${
                  config.shell === "zsh"
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Zsh (الافتراضي)
              </button>
              <button
                type="button"
                onClick={() => onChange({ ...config, shell: "bash" })}
                className={`py-2 rounded-md text-xs font-medium cursor-pointer ${
                  config.shell === "bash"
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Bash
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              نموذج المخطّط (Planner Model)
            </label>
            <select
              dir="ltr"
              value={config.plannerModel}
              onChange={(e) =>
                onChange({
                  ...config,
                  plannerModel: e.target.value as ArtexKitConfig["plannerModel"],
                })
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value="gemini-4-hydrogen">
                gemini-4-hydrogen (قياسي / سريع)
              </option>
              <option value="gemini-4-neon">
                gemini-4-neon (متقدم — يتطلب مفتاح مدفوع)
              </option>
              <option value="gemini-4-carbon">
                gemini-4-carbon (تدقيق عميق — يتطلب مفتاح مدفوع)
              </option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              نموذج العمال السريع (Worker Model)
            </label>
            <select
              dir="ltr"
              value={config.workerModel}
              onChange={(e) =>
                onChange({
                  ...config,
                  workerModel: e.target.value as ArtexKitConfig["workerModel"],
                })
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value="gemini-4-hydrogen">gemini-4-hydrogen</option>
              <option value="gemini-3.1-flash-lite">
                gemini-3.1-flash-lite (الأخف تكلفة)
              </option>
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="block text-xs text-slate-400">
                منفذ بوابة التوجيه
              </label>
              <input
                type="number"
                dir="ltr"
                value={config.gatewayPort}
                onChange={(e) =>
                  onChange({
                    ...config,
                    gatewayPort: Number(e.target.value) || 4000,
                  })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs text-slate-400">
                منفذ MITM Proxy
              </label>
              <input
                type="number"
                dir="ltr"
                value={config.mitmPort}
                onChange={(e) =>
                  onChange({
                    ...config,
                    mitmPort: Number(e.target.value) || 8081,
                  })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-slate-800 text-xs text-slate-300">
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.useOllamaFallback}
                onChange={(e) =>
                  onChange({ ...config, useOllamaFallback: e.target.checked })
                }
                className="rounded border-slate-600 bg-slate-950 accent-sky-500"
              />
              <span>إضافة نموذج Ollama محلي كبديل احتياطي</span>
            </label>

            {config.useOllamaFallback && (
              <input
                type="text"
                dir="ltr"
                value={config.ollamaModel}
                onChange={(e) =>
                  onChange({ ...config, ollamaModel: e.target.value })
                }
                placeholder="qwen2.5-coder:14b"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-500"
              />
            )}

            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.enablePromptGuard}
                onChange={(e) =>
                  onChange({ ...config, enablePromptGuard: e.target.checked })
                }
                className="rounded border-slate-600 bg-slate-950 accent-sky-500"
              />
              <span>تفعيل عزل حقن الأوامر (ARTEX_PROMPT_GUARD)</span>
            </label>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="space-y-2">
          <h2 className="text-sm font-semibold text-white">
            معاينة مسارات التوجيه الذكي
          </h2>
          <CodeBlock label="routing summary" code={routingPreview} />
        </div>
        <div className="space-y-2">
          <h2 className="text-sm font-semibold text-white">
            أوامر التشغيل السريع على Kali Linux
          </h2>
          <CodeBlock label="kali@terminal" code={quickRunBlock} />
        </div>
      </section>
    </div>
  );
}
