import { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Cpu,
  Download,
  KeyRound,
  Loader2,
  Lock,
  MessageSquare,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wallet,
  Zap,
} from "lucide-react";
import {
  MODEL_CAPABILITY_REGISTRY,
  type ModelProviderId,
  type ModelUsageEntry,
  type ProviderHealthSnapshot,
  type ProviderPolicy,
} from "../types/models";

interface BrainCenterViewProps {
  emergencyStop: boolean;
  policies: ProviderPolicy[];
  usageLedger: ModelUsageEntry[];
  onUpdatePolicy: (id: ModelProviderId, patch: Partial<ProviderPolicy>) => void;
  onMovePriority: (id: ModelProviderId, direction: "up" | "down") => void;
  onClearUsage: () => void;
  onOpenChatWithCouncil: () => void;
}

const STATUS_META: Record<
  ProviderHealthSnapshot["status"],
  { label: string; textClass: string }
> = {
  configured: { label: "مهيأ على الخادم", textClass: "text-emerald-400" },
  missing_key: { label: "بانتظار مفتاح بيئة", textClass: "text-amber-400" },
  local_only: { label: "محلي (Ollama)", textClass: "text-cyan-400" },
  unreachable: { label: "محظور / غير آمن", textClass: "text-red-400" },
};

export function BrainCenterView({
  emergencyStop,
  policies,
  usageLedger,
  onUpdatePolicy,
  onMovePriority,
  onClearUsage,
  onOpenChatWithCouncil,
}: BrainCenterViewProps) {
  const [health, setHealth] = useState<ProviderHealthSnapshot[]>([]);
  const [checking, setChecking] = useState(false);
  const [lastCheck, setLastCheck] = useState<string | null>(null);
  const [customHostLabel, setCustomHostLabel] = useState("");
  const [activeSection, setActiveSection] = useState<
    "architecture" | "routing" | "privacy" | "budget" | "registry"
  >("architecture");

  // Live provider connectivity test state
  const [testingId, setTestingId] = useState<ModelProviderId | null>(null);
  const [testResults, setTestResults] = useState<
    Partial<Record<ModelProviderId, { ok: boolean; latencyMs: number; detail: string; modelUsed?: string }>>
  >({});

  // Smart Cost/Speed Model Routing Policy (no secrets)
  const [triageProvider, setTriageProvider] = useState<ModelProviderId>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("conquer4_model_routing_v1") || "{}") as {
        triageProvider?: ModelProviderId;
      };
      return saved.triageProvider ?? "local_v4";
    } catch {
      return "local_v4";
    }
  });
  const [reportProvider, setReportProvider] = useState<ModelProviderId>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("conquer4_model_routing_v1") || "{}") as {
        reportProvider?: ModelProviderId;
      };
      return saved.reportProvider ?? "gemini";
    } catch {
      return "gemini";
    }
  });
  const [routingSavedMsg, setRoutingSavedMsg] = useState<string | null>(null);

  // Local encrypted config file packager (encrypts an uploaded local file only — zero raw API key text inputs)
  const [selectedConfigFile, setSelectedConfigFile] = useState<File | null>(null);
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [encryptBusy, setEncryptBusy] = useState(false);
  const [encryptNotice, setEncryptNotice] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  const handleTestProvider = async (providerId: ModelProviderId) => {
    if (emergencyStop || testingId) return;
    setTestingId(providerId);
    try {
      const res = await fetch("/api/conquer/models/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ providerId }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        latencyMs?: number;
        detail?: string;
        modelUsed?: string;
      };
      setTestResults((prev) => ({
        ...prev,
        [providerId]: {
          ok: Boolean(json.ok),
          latencyMs: Number(json.latencyMs ?? 0),
          detail: json.detail ?? (res.ok ? "الاتصال ناجح." : "تعذر الاتصال."),
          modelUsed: json.modelUsed,
        },
      }));
    } catch (err: unknown) {
      setTestResults((prev) => ({
        ...prev,
        [providerId]: {
          ok: false,
          latencyMs: 0,
          detail: err instanceof Error ? err.message : "خطأ في اختبار الاتصال.",
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleSaveRouting = (nextTriage: ModelProviderId, nextReport: ModelProviderId) => {
    setTriageProvider(nextTriage);
    setReportProvider(nextReport);
    try {
      localStorage.setItem(
        "conquer4_model_routing_v1",
        JSON.stringify({ triageProvider: nextTriage, reportProvider: nextReport })
      );
      setRoutingSavedMsg("تم حفظ سياسة التوجيه الذكي محلياً.");
      window.setTimeout(() => setRoutingSavedMsg(null), 2500);
    } catch {
      // ignore storage errors
    }
  };

  const handleEncryptAndDownloadFile = async () => {
    if (!selectedConfigFile || vaultPassphrase.length < 10) {
      setEncryptNotice({
        tone: "error",
        text: "اختر ملف إعدادات محلياً وأدخل عبارة مرور قوية (10 أحرف على الأقل).",
      });
      return;
    }
    setEncryptBusy(true);
    setEncryptNotice(null);
    try {
      const plaintext = await selectedConfigFile.arrayBuffer();
      const enc = new TextEncoder();
      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const baseKey = await window.crypto.subtle.importKey(
        "raw",
        enc.encode(vaultPassphrase),
        "PBKDF2",
        false,
        ["deriveKey"]
      );
      const aesKey = await window.crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
      );
      const ciphertext = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        aesKey,
        plaintext
      );
      const toB64 = (buf: ArrayBuffer | Uint8Array) => {
        const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        let bin = "";
        bytes.forEach((b) => {
          bin += String.fromCharCode(b);
        });
        return btoa(bin);
      };
      const payload = JSON.stringify(
        {
          format: "CONQUER4_LOCAL_CONFIG_VAULT_V1",
          cipher: "AES-256-GCM",
          kdf: "PBKDF2-SHA256-150000",
          sourceFileName: selectedConfigFile.name,
          createdAt: new Date().toISOString(),
          saltB64: toB64(salt),
          ivB64: toB64(iv),
          ciphertextB64: toB64(ciphertext),
        },
        null,
        2
      );
      const blob = new Blob([payload], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "conquer4-config.enc.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      // Clear sensitive inputs from memory immediately
      setVaultPassphrase("");
      setSelectedConfigFile(null);
      setEncryptNotice({
        tone: "ok",
        text: "تم تشفير الملف محلياً داخل الذاكرة وتنزيله (conquer4-config.enc.json) ومسح عبارة المرور من الذاكرة.",
      });
    } catch (err: unknown) {
      setEncryptNotice({
        tone: "error",
        text: err instanceof Error ? err.message : "فشل التشفير المحلي.",
      });
    } finally {
      setEncryptBusy(false);
    }
  };

  const fetchHealth = async () => {
    setChecking(true);
    try {
      const res = await fetch("/api/conquer/models/health");
      if (!res.ok) return;
      const data = (await res.json()) as {
        checkedAt?: string;
        providers?: ProviderHealthSnapshot[];
        customMeta?: { hostLabel?: string };
      };
      if (Array.isArray(data.providers)) {
        setHealth(data.providers);
      }
      setCustomHostLabel(data.customMeta?.hostLabel ?? "");
      setLastCheck(data.checkedAt ?? new Date().toISOString());
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => {
    void fetchHealth();
  }, []);

  const healthMap = useMemo(() => {
    const map = new Map<ModelProviderId, ProviderHealthSnapshot>();
    health.forEach((h) => map.set(h.id, h));
    return map;
  }, [health]);

  const sortedPolicies = useMemo(
    () => [...policies].sort((a, b) => a.priorityOrder - b.priorityOrder),
    [policies]
  );

  const usageByProvider = useMemo(() => {
    const map = new Map<
      ModelProviderId,
      { requests: number; tokens: number; cost: number }
    >();
    usageLedger.forEach((u) => {
      const curr = map.get(u.providerId) ?? { requests: 0, tokens: 0, cost: 0 };
      curr.requests += 1;
      curr.tokens += u.estInputTokens + u.estOutputTokens;
      curr.cost += u.estCostUsd;
      map.set(u.providerId, curr);
    });
    return map;
  }, [usageLedger]);

  const totalCost = usageLedger.reduce((acc, u) => acc + u.estCostUsd, 0);
  const configuredCloudCount = health.filter(
    (h) => h.id !== "local_v4" && h.status === "configured"
  ).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-[#1f2b3c] pb-5">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.2em] text-cyan-400" dir="ltr">
            CONQUER AI BRAIN CENTER
          </div>
          <h1 className="text-2xl font-bold text-white">
            مركز إدارة العقول وبوابة تعدد النماذج (118–134)
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            يظل <span className="text-white font-semibold">CONQUER</span> هو
            المنصة والمدير وصاحب قرار الحوكمة. تعمل النماذج الخارجية كعقول
            اختيارية خلف بوابة موحدة خاضعة لفحص النطاق والخصوصية والميزانية.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void fetchHealth()}
            disabled={checking}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#0d131d] hover:border-cyan-500/60 text-xs text-slate-200 cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${checking ? "animate-spin" : ""}`} />
            <span>فحص المزودين</span>
          </button>
          <button
            type="button"
            onClick={onOpenChatWithCouncil}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold cursor-pointer whitespace-nowrap"
          >
            <MessageSquare className="w-3.5 h-3.5" />
            <span>فتح مجلس AI Council</span>
          </button>
        </div>
      </section>

      {/* Top KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4">
          <div className="text-[11px] text-slate-400">عقول خارجية مهيأة</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-400 mt-1">
            {configuredCloudCount} / 4
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            عبر متغيرات بيئة الخادم فقط
          </div>
        </div>
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4">
          <div className="text-[11px] text-slate-400">النموذج المحلي الأساسي</div>
          <div className="text-base font-bold font-mono text-white mt-2" dir="ltr">
            CONQUER V4
          </div>
          <div className="text-[10px] text-cyan-400/90 mt-1">
            يعمل دون اتصال عبر Ollama
          </div>
        </div>
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4">
          <div className="text-[11px] text-slate-400">الطلبات المسجلة</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-white mt-1">
            {usageLedger.length}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            مع توثيق اسم النموذج الفعلي
          </div>
        </div>
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4">
          <div className="text-[11px] text-slate-400">التكلفة التقديرية التراكمية</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1" dir="ltr">
            ${totalCost.toFixed(4)}
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            {lastCheck ? `آخر فحص ${lastCheck.slice(11, 19)}` : "بانتظار الفحص"}
          </div>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0d131d] border border-[#1f2b3c] w-fit">
        {(
          [
            { id: "architecture", label: "المعمارية والصحة" },
            { id: "routing", label: "التوجيه الذكي والخزنة" },
            { id: "privacy", label: "الخصوصية والبدائل" },
            { id: "budget", label: "الاستهلاك والميزانية" },
            { id: "registry", label: "سجل القدرات" },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveSection(tab.id)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
              activeSection === tab.id
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/40"
                : "text-slate-400 hover:text-white border border-transparent"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeSection === "architecture" && (
        <div className="space-y-6">
          {/* Architecture Preview Board */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            {/* Local Intelligence */}
            <section className="lg:col-span-4 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 flex flex-col justify-between space-y-4">
              <div className="space-y-2">
                <div className="text-[11px] font-mono text-cyan-400" dir="ltr">
                  LOCAL INTELLIGENCE
                </div>
                <h2 className="text-lg font-bold text-white">CONQUER V4</h2>
                <p className="text-xs text-slate-300 leading-relaxed">
                  النموذج الأساسي المصمم للعمل محلياً دون اتصال بالإنترنت، يتولى
                  تنسيق النتائج ومراقبة الحوكمة على أجهزة Kali Linux وWindows.
                </p>
              </div>
              <div className="pt-3 border-t border-[#1f2b3c] flex items-center justify-between text-[11px]">
                <span className="text-cyan-400 font-medium">وضع محلي آمن</span>
                <span className="font-mono text-slate-400" dir="ltr">
                  $0.00 / Air-Gapped
                </span>
              </div>
            </section>

            {/* Model Router Center */}
            <section className="lg:col-span-3 rounded-xl border border-cyan-500/40 bg-[#0b1521] p-5 flex flex-col justify-center items-center text-center space-y-3">
              <Cpu className="w-8 h-8 text-cyan-400" />
              <div className="font-mono text-xs font-bold text-white" dir="ltr">
                MODEL ROUTER
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                يختار العقل المناسب وفق: نوع المهمة · الصلاحيات · الخصوصية ·
                التكلفة · سلسلة البدائل.
              </p>
              <div className="text-[10px] text-red-400 pt-2 border-t border-[#1f2b3c] w-full">
                لا يتجاوز أي نموذج Scope Checker
              </div>
            </section>

            {/* External Intelligence */}
            <section className="lg:col-span-5 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3">
              <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2.5">
                <span className="text-[11px] font-mono text-red-400" dir="ltr">
                  EXTERNAL INTELLIGENCE
                </span>
                <span className="text-[10px] text-slate-400">
                  مفاتيح اختيارية على الخادم
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {MODEL_CAPABILITY_REGISTRY.filter((m) => m.tier === "cloud").map(
                  (m) => {
                    const snap = healthMap.get(m.id);
                    const meta = snap
                      ? STATUS_META[snap.status]
                      : { label: "جاري الفحص", textClass: "text-slate-400" };
                    const pol = policies.find((p) => p.id === m.id);
                    return (
                      <div
                        key={m.id}
                        className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-3 space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold text-white" dir="ltr">
                            {m.name}
                          </span>
                          <span className={`text-[10px] font-medium ${meta.textClass}`}>
                            {meta.label}
                          </span>
                        </div>
                        <div className="text-[10px] text-slate-400">
                          {m.vendor}
                        </div>
                        <div className="text-[10px] font-mono text-slate-500 truncate" dir="ltr">
                          {m.id === "custom" && customHostLabel
                            ? customHostLabel
                            : m.envVarName}
                        </div>
                        <div className="pt-1 flex items-center justify-between gap-2 text-[10px]">
                          <span className={pol?.enabled ? "text-cyan-400" : "text-slate-500"}>
                            {pol?.enabled ? "مسموح" : "معطل"} · #{pol?.priorityOrder ?? "-"}
                          </span>
                          <button
                            type="button"
                            onClick={() => void handleTestProvider(m.id)}
                            disabled={testingId === m.id || emergencyStop}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[#1f2b3c] hover:border-cyan-500/50 text-slate-200 cursor-pointer"
                          >
                            {testingId === m.id ? (
                              <Loader2 className="w-2.5 h-2.5 animate-spin text-cyan-400" />
                            ) : (
                              <Zap className="w-2.5 h-2.5 text-cyan-400" />
                            )}
                            <span>اختبار</span>
                          </button>
                        </div>
                        {testResults[m.id] && (
                          <div
                            className={`text-[10px] pt-1 border-t border-[#1f2b3c]/70 ${
                              testResults[m.id]?.ok ? "text-emerald-400" : "text-amber-400"
                            }`}
                          >
                            {testResults[m.id]?.ok ? "نجح" : "تنبيه"} ({testResults[m.id]?.latencyMs}ms):{" "}
                            {testResults[m.id]?.detail}
                          </div>
                        )}
                      </div>
                    );
                  }
                )}
              </div>
            </section>
          </div>

          {/* Server-Side Secret Store Info (#119) — Zero raw key inputs in browser */}
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <span>إدارة المفاتيح الآمنة (Backend Secret Store)</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
                لا تُقبل مفاتيح API ولا تُخزّن داخل المتصفح إطلاقاً. في هذه
                المعاينة تُضبط المفاتيح حصرياً عبر متغيرات بيئة الخادم (
                <span className="font-mono text-slate-200" dir="ltr">
                  GEMINI_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY,
                  CUSTOM_LLM_ENDPOINT, CUSTOM_LLM_API_KEY
                </span>
                ). للتشغيل المحلي على كالي أو ويندوز يمكنك تنزيل وحدة مخزن
                الأسرار المشفّر (<span className="font-mono text-cyan-300" dir="ltr">AES-256-GCM</span>).
              </p>
            </div>
            <a
              href="/api/conquer/download-v4?kind=secrets"
              download="secret-store-local.mjs"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-950/60 text-cyan-200 text-xs font-semibold whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>تنزيل Secret Store المحلي</span>
            </a>
          </section>
        </div>
      )}

      {activeSection === "routing" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Smart Cost/Speed Model Routing */}
          <section className="xl:col-span-6 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-3">
              <div>
                <h2 className="text-sm font-bold text-white">التوجيه الذكي حسب التكلفة والسرعة</h2>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  افصل بين نموذج خفيف/محلي للفرز السريع ونموذج أعلى دقة لصياغة التقارير النهائية وربط CVSS/CWE.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleTestProvider("local_v4")}
                disabled={testingId === "local_v4" || emergencyStop}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-[11px] text-cyan-300 cursor-pointer shrink-0"
              >
                {testingId === "local_v4" ? <Loader2 className="w-3 h-3 animate-spin" /> : <Zap className="w-3 h-3" />}
                <span>فحص Ollama</span>
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <label className="block space-y-1.5">
                <span className="text-slate-300 font-semibold">1. نموذج فرز المخرجات وتصنيف المسارات (خفيف / محلي)</span>
                <select
                  value={triageProvider}
                  onChange={(e) => handleSaveRouting(e.target.value as ModelProviderId, reportProvider)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500/60"
                >
                  {MODEL_CAPABILITY_REGISTRY.map((m) => (
                    <option key={m.id} value={m.id} className="bg-[#0d131d]">
                      {m.name} — {m.tier === "local" ? "محلي ($0)" : "سحابي"}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1.5">
                <span className="text-slate-300 font-semibold">2. نموذج صياغة التقارير وربط CVSS/CWE (أعلى دقة)</span>
                <select
                  value={reportProvider}
                  onChange={(e) => handleSaveRouting(triageProvider, e.target.value as ModelProviderId)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500/60"
                >
                  {MODEL_CAPABILITY_REGISTRY.map((m) => (
                    <option key={m.id} value={m.id} className="bg-[#0d131d]">
                      {m.name} — {m.tier === "local" ? "محلي ($0)" : "سحابي"}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {routingSavedMsg && (
              <div className="text-[11px] text-emerald-400 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{routingSavedMsg}</span>
              </div>
            )}

            {testResults.local_v4 && (
              <div
                className={`rounded-lg border p-3 text-[11px] ${
                  testResults.local_v4.ok
                    ? "border-emerald-500/35 bg-emerald-950/20 text-emerald-200"
                    : "border-amber-500/35 bg-amber-950/20 text-amber-200"
                }`}
              >
                Ollama ({testResults.local_v4.latencyMs}ms): {testResults.local_v4.detail}
              </div>
            )}
          </section>

          {/* In-Memory Encrypted Local Config File Packager */}
          <section className="xl:col-span-6 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
            <div className="flex items-center gap-2 border-b border-[#1f2b3c] pb-3">
              <Lock className="w-4 h-4 text-cyan-400" />
              <div>
                <h2 className="text-sm font-bold text-white">حزمة تشفير ملف إعدادات المحلي (AES-256-GCM)</h2>
                <p className="text-[11px] text-slate-400">
                  اختر ملف إعداداتك المحلي (مثل <span className="font-mono" dir="ltr">.env</span>) لتشفيره داخل ذاكرة المتصفح وتنزيله كملف <span className="font-mono" dir="ltr">.enc.json</span> لنقله بأمان إلى Kali Linux. لا يُرفع الملف للخادم ولا يُخزَّن أي مفتاح هنا.
                </p>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <label className="block space-y-1.5">
                <span className="text-slate-300 font-semibold">اختر ملف الإعدادات المحلي من جهازك</span>
                <input
                  type="file"
                  onChange={(e) => setSelectedConfigFile(e.target.files?.[0] ?? null)}
                  className="block w-full text-xs text-slate-300 file:ml-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-[#1f2b3c] file:bg-[#070b11] file:text-cyan-300 file:cursor-pointer"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-slate-300 font-semibold">عبارة مرور التشفير (10 أحرف على الأقل — تُمسح فوراً بعد التنزيل)</span>
                <input
                  type="password"
                  value={vaultPassphrase}
                  onChange={(e) => setVaultPassphrase(e.target.value)}
                  placeholder="أدخل عبارة مرور قوية لفك التشفير لاحقاً"
                  autoComplete="new-password"
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500/60"
                />
              </label>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void handleEncryptAndDownloadFile()}
                  disabled={encryptBusy}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 text-slate-950 text-xs font-bold cursor-pointer"
                >
                  {encryptBusy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
                  <span>تشفير وتنزيل .enc.json</span>
                </button>
                <a
                  href="/api/conquer/download-v4?kind=secrets"
                  download="secret-store-local.mjs"
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-slate-200 text-xs font-medium"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  <span>أداة فك التشفير المحلية</span>
                </a>
              </div>

              {encryptNotice && (
                <div
                  className={`rounded-lg border p-3 text-[11px] ${
                    encryptNotice.tone === "ok"
                      ? "border-emerald-500/35 bg-emerald-950/20 text-emerald-200"
                      : "border-red-500/35 bg-red-950/20 text-red-200"
                  }`}
                >
                  {encryptNotice.text}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {activeSection === "privacy" && (
        <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1f2b3c] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>ضوابط الخصوصية وسلسلة البدائل (Fallback Chain)</span>
            </div>
            <span className="text-[11px] text-slate-400">
              الترتيب الأعلى يُجرب أولاً عند تفعيل الموجه أو حدوث عطل
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-right border-collapse">
              <thead>
                <tr className="border-b border-[#1f2b3c] text-slate-400 bg-[#0a0f17]">
                  <th className="py-2.5 px-3">الأولوية</th>
                  <th className="py-2.5 px-3">العقل</th>
                  <th className="py-2.5 px-3">التفعيل</th>
                  <th className="py-2.5 px-3">سياق المختبر</th>
                  <th className="py-2.5 px-3">رفع الملفات</th>
                  <th className="py-2.5 px-3">موافقة صريحة</th>
                </tr>
              </thead>
              <tbody>
                {sortedPolicies.map((pol, idx) => {
                  const cap = MODEL_CAPABILITY_REGISTRY.find(
                    (c) => c.id === pol.id
                  );
                  return (
                    <tr
                      key={pol.id}
                      className="border-b border-[#1f2b3c]/70 hover:bg-white/[0.02]"
                    >
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5 font-mono text-slate-300 tabular-nums">
                          <span>{pol.priorityOrder}</span>
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => onMovePriority(pol.id, "up")}
                            className="p-0.5 text-slate-400 hover:text-cyan-400 disabled:opacity-30 cursor-pointer"
                            aria-label="رفع الأولوية"
                          >
                            <ArrowUp className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={idx === sortedPolicies.length - 1}
                            onClick={() => onMovePriority(pol.id, "down")}
                            className="p-0.5 text-slate-400 hover:text-cyan-400 disabled:opacity-30 cursor-pointer"
                            aria-label="خفض الأولوية"
                          >
                            <ArrowDown className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-white" dir="ltr">
                          {cap?.name ?? pol.id}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {cap?.tier === "local" ? "محلي / دون إنترنت" : "سحابي خارجي"}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={pol.enabled}
                          onChange={(e) =>
                            onUpdatePolicy(pol.id, { enabled: e.target.checked })
                          }
                          className="accent-cyan-500 cursor-pointer"
                        />
                      </td>
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={pol.allowWorkspaceContext}
                          onChange={(e) =>
                            onUpdatePolicy(pol.id, {
                              allowWorkspaceContext: e.target.checked,
                            })
                          }
                          className="accent-cyan-500 cursor-pointer"
                        />
                      </td>
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={pol.allowFileUploads}
                          onChange={(e) =>
                            onUpdatePolicy(pol.id, {
                              allowFileUploads: e.target.checked,
                            })
                          }
                          className="accent-cyan-500 cursor-pointer"
                        />
                      </td>
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={pol.requireConsentPerRequest}
                          disabled={pol.id === "local_v4"}
                          onChange={(e) =>
                            onUpdatePolicy(pol.id, {
                              requireConsentPerRequest: e.target.checked,
                            })
                          }
                          className="accent-red-500 cursor-pointer"
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {emergencyStop && (
            <div className="px-5 py-3 border-t border-red-500/40 bg-red-950/30 text-xs text-red-200 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              <span>نظام الإيقاف الطارئ فعّال — كافة الاستدعاءات الخارجية موقوفة مؤقتاً.</span>
            </div>
          )}
        </section>
      )}

      {activeSection === "budget" && (
        <div className="space-y-5">
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2b3c] pb-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Wallet className="w-4 h-4 text-cyan-400" />
                <span>الميزانية الشهرية وسقف الاستهلاك لكل مزود</span>
              </div>
              <button
                type="button"
                onClick={onClearUsage}
                className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-red-400 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>تصفير الدفتر</span>
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {MODEL_CAPABILITY_REGISTRY.map((cap) => {
                const pol = policies.find((p) => p.id === cap.id);
                const stats = usageByProvider.get(cap.id) ?? {
                  requests: 0,
                  tokens: 0,
                  cost: 0,
                };
                const overBudget =
                  pol && pol.monthlyBudgetUsd > 0 && stats.cost >= pol.monthlyBudgetUsd;
                return (
                  <div
                    key={cap.id}
                    className={`rounded-lg border p-4 space-y-2.5 bg-[#070b11] ${
                      overBudget ? "border-red-500/60" : "border-[#1f2b3c]"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-white" dir="ltr">
                        {cap.name}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-cyan-400" dir="ltr">
                        ${stats.cost.toFixed(4)}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                      {stats.requests} طلب · {stats.tokens} توكن تقريبي
                    </div>
                    {pol && cap.tier === "cloud" && (
                      <div className="flex items-center justify-between gap-2 pt-2 border-t border-[#1f2b3c] text-[11px]">
                        <label className="text-slate-400">سقف شهري ($):</label>
                        <input
                          type="number"
                          min={0}
                          step={5}
                          value={pol.monthlyBudgetUsd}
                          onChange={(e) =>
                            onUpdatePolicy(cap.id, {
                              monthlyBudgetUsd: Math.max(0, Number(e.target.value) || 0),
                            })
                          }
                          className="w-20 rounded border border-[#1f2b3c] bg-[#0d131d] px-2 py-1 font-mono text-white text-left"
                          dir="ltr"
                        />
                      </div>
                    )}
                    {overBudget && (
                      <div className="text-[10px] text-red-400 flex items-center gap-1">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>تم تجاوز الميزانية المحددة</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3">
            <h3 className="text-xs font-semibold text-white">
              آخر الاستدعاءات المسجلة ({usageLedger.length})
            </h3>
            {usageLedger.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">
                لم يُسجّل أي استدعاء لنموذج بعد. جرّب المحادثة الموحدة أو مجلس الذكاء.
              </p>
            ) : (
              <div className="overflow-x-auto max-h-64 overflow-y-auto">
                <table className="w-full text-[11px] text-right border-collapse">
                  <thead>
                    <tr className="border-b border-[#1f2b3c] text-slate-400">
                      <th className="py-2 px-2">الوقت</th>
                      <th className="py-2 px-2">المزود</th>
                      <th className="py-2 px-2">النموذج الفعلي</th>
                      <th className="py-2 px-2">الوضع</th>
                      <th className="py-2 px-2">الزمن</th>
                      <th className="py-2 px-2">التكلفة</th>
                    </tr>
                  </thead>
                  <tbody>
                    {usageLedger.slice(0, 30).map((u) => (
                      <tr key={u.id} className="border-b border-[#1f2b3c]/50">
                        <td className="py-2 px-2 font-mono text-slate-400" dir="ltr">
                          {u.timestamp.slice(11, 19)}
                        </td>
                        <td className="py-2 px-2 font-mono text-cyan-300" dir="ltr">
                          {u.providerId}
                        </td>
                        <td className="py-2 px-2 font-mono text-slate-200" dir="ltr">
                          {u.modelUsed}
                          {u.fallbackFrom ? ` (بديل عن ${u.fallbackFrom})` : ""}
                        </td>
                        <td className="py-2 px-2 text-slate-300">{u.mode}</td>
                        <td className="py-2 px-2 font-mono tabular-nums text-slate-400" dir="ltr">
                          {u.latencyMs}ms
                        </td>
                        <td className="py-2 px-2 font-mono tabular-nums text-emerald-400" dir="ltr">
                          ${u.estCostUsd.toFixed(5)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {activeSection === "registry" && (
        <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1f2b3c] text-sm font-semibold text-white">
            سجل قدرات النماذج وحدودها (Model Capability Registry)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-right border-collapse">
              <thead>
                <tr className="border-b border-[#1f2b3c] text-slate-400 bg-[#0a0f17]">
                  <th className="py-2.5 px-3">العقل</th>
                  <th className="py-2.5 px-3">السياق</th>
                  <th className="py-2.5 px-3">الخصوصية</th>
                  <th className="py-2.5 px-3">نقاط القوة</th>
                  <th className="py-2.5 px-3">الحدود</th>
                </tr>
              </thead>
              <tbody>
                {MODEL_CAPABILITY_REGISTRY.map((cap) => (
                  <tr key={cap.id} className="border-b border-[#1f2b3c]/70">
                    <td className="py-3 px-3">
                      <div className="font-bold text-white" dir="ltr">{cap.name}</div>
                      <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                        {cap.modelTag}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-cyan-300 whitespace-nowrap" dir="ltr">
                      {cap.maxContextLabel}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      {cap.privacyTier === "air_gapped" ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          محلي معزول
                        </span>
                      ) : (
                        <span className="text-amber-400">بوابة موافقة</span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-slate-300 max-w-xs">
                      {cap.strengths.join(" · ")}
                    </td>
                    <td className="py-3 px-3 text-slate-400 max-w-xs">
                      {cap.limitations}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
