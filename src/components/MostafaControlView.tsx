import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Box,
  Cpu,
  Database,
  HardDrive,
  Layers,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Workflow,
  ArrowLeft,
} from "lucide-react";
import type { FrontFaceDestination } from "./ConquerFrontFace";

interface ControlModule {
  id: string;
  name: string;
  labelAr: string;
  status: string;
  route: string;
}

interface ArtexLayer {
  layer: string;
  titleAr: string;
  mode: string;
  status: string;
  detail: string;
}

interface UnifiedEngine {
  id: number;
  name: string;
  labelAr: string;
  status: "IMPLEMENTED" | "PARTIAL" | "PLANNED";
  location: string;
  isolation: string;
  evidenceNote: string;
}

interface ControlOverviewResponse {
  platform: string;
  founder: string;
  version: string;
  checkedAt: string;
  uptimeSec: number;
  memoryRssMb: number;
  primaryAiArchitecture: string;
  legacyGgufStatus: string;
  controlModules: ControlModule[];
  artexLayers: ArtexLayer[];
  ragSummary: {
    version: number;
    lastReindexedAt: string;
    totalDocs: number;
  };
  vulnSummary: {
    lastSyncedAt: string | null;
    totalCatalog: number;
    sourcesCount: number;
    latestSyncAdded: number;
  };
  containersSummary: {
    dockerDaemonConnected: boolean;
    totalServices: number;
    inAppActive: number;
    composeReady: number;
    planned: number;
  };
  enginesSummary: {
    total: number;
    implemented: number;
    partial: number;
    planned: number;
  };
  engines: UnifiedEngine[];
  persistentStore: {
    dataDir: string;
    files: Array<{ name: string; sizeBytes: number; updatedAt: string }>;
  };
}

interface MostafaControlViewProps {
  onNavigate: (dest: FrontFaceDestination) => void;
  onOpenTerminal: () => void;
}

function statusBadgeClass(status: string): string {
  const s = status.toUpperCase();
  if (s === "ACTIVE" || s === "IMPLEMENTED" || s === "VERIFIED") {
    return "text-emerald-400";
  }
  if (s === "PARTIAL" || s === "LOCAL_CONFIG_ONLY" || s === "CONCEPTUAL") {
    return "text-amber-400";
  }
  return "text-slate-400";
}

function moduleToDest(id: string): FrontFaceDestination | "terminal" {
  switch (id) {
    case "project_registry":
    case "architecture_map":
      return { type: "command_sub", sub: "matrix" };
    case "model_registry":
      return { type: "tab", tab: "brains" };
    case "knowledge_rag":
      return { type: "tab", tab: "rag" };
    case "container_manager":
      return { type: "tab", tab: "containers" };
    case "tool_registry":
      return { type: "tab", tab: "pentest" };
    case "workflow_manager":
      return { type: "tab", tab: "autonomous" };
    case "vulnerability_intel":
      return { type: "code_sub", sub: "vulns" };
    case "testing_center":
      return { type: "code_sub", sub: "validate" };
    case "audit_logs":
      return { type: "knowledge_sub", sub: "audit" };
    case "jr7_terminal":
      return "terminal";
    default:
      return { type: "tab", tab: "command" };
  }
}

export function MostafaControlView({
  onNavigate,
  onOpenTerminal,
}: MostafaControlViewProps) {
  const [data, setData] = useState<ControlOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/control/overview");
      const json = (await res.json()) as ControlOverviewResponse & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذر تحميل حالة MOSTAFA CONTROL.");
      setData(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "خطأ أثناء الاتصال بالخادم المحلي.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.22em] text-red-400" dir="ltr">
            MOSTAFA CONTROL — UNIFIED LOCAL ORCHESTRATION HUB
          </div>
          <h1 className="text-xl sm:text-2xl font-bold text-white">
            CYBER CONQUER 4 — MOSTAFA CONTROL
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            مركز التحكم والإدارة الموحّد للمؤسس <span className="font-mono text-cyan-300" dir="ltr">MOSTOFAJR7 (Mostafa Mohamed)</span>.
            يجمع إدارة النماذج، قاعدة المعرفة وRAG، طبقة ARTEX، استخبارات الثغرات متعددة المصادر، وسجل المحركات الـ 14 في واجهة محلية شفافة دون بيانات وهمية.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadOverview()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-xs text-slate-200 cursor-pointer"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" /> : <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />}
            <span>تحديث الحالة الحقيقية</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate({ type: "tab", tab: "autonomous" })}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer"
          >
            <Workflow className="w-3.5 h-3.5" />
            <span>بدء مهمة تلقائية</span>
          </button>
        </div>
      </section>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-xs text-red-200">
          {error}
        </div>
      )}

      {loading && !data && (
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-10 text-center text-xs text-slate-400 flex items-center justify-center gap-2">
          <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
          <span>جاري قراءة الحالة الحية للخادم المحلي...</span>
        </div>
      )}

      {data && (
        <>
          {/* Live Real Metrics */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center justify-between">
                <span>مستندات المعرفة (RAG)</span>
                <Database className="w-3.5 h-3.5 text-cyan-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-white">
                {data.ragSummary.totalDocs}
              </div>
              <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                Index v{data.ragSummary.version} · Persistent JSON
              </div>
            </div>

            <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center justify-between">
                <span>كتالوج الثغرات الموحد</span>
                <ShieldCheck className="w-3.5 h-3.5 text-red-500" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-white">
                {data.vulnSummary.totalCatalog}
              </div>
              <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                {data.vulnSummary.sourcesCount} Sources · +{data.vulnSummary.latestSyncAdded} last diff
              </div>
            </div>

            <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center justify-between">
                <span>المحركات الـ 14</span>
                <Cpu className="w-3.5 h-3.5 text-emerald-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-white">
                {data.enginesSummary.implemented}
                <span className="text-sm text-slate-500">/{data.enginesSummary.total}</span>
              </div>
              <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                {data.enginesSummary.partial} partial · {data.enginesSummary.planned} planned
              </div>
            </div>

            <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-1">
              <div className="text-[11px] text-slate-400 flex items-center justify-between">
                <span>الخادم المحلي (Live)</span>
                <Activity className="w-3.5 h-3.5 text-cyan-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-white" dir="ltr">
                {data.memoryRssMb} MB
              </div>
              <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                Uptime: {data.uptimeSec}s · Docker: {data.containersSummary.dockerDaemonConnected ? "ON" : "OFF"}
              </div>
            </div>
          </div>

          {/* Primary AI Architecture Decision Banner */}
          <section className="rounded-xl border border-cyan-500/30 bg-[#0a111c] p-4 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-1">
              <div className="text-[11px] font-mono text-cyan-400" dir="ltr">PRIMARY AI ARCHITECTURE</div>
              <div className="text-white font-semibold">{data.primaryAiArchitecture}</div>
            </div>
            <div className="space-y-1">
              <div className="text-[11px] font-mono text-amber-400" dir="ltr">LEGACY GGUF / QLORA POLICY</div>
              <div className="text-slate-300">{data.legacyGgufStatus}</div>
            </div>
          </section>

          {/* 11 MOSTAFA CONTROL Modules */}
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-3">
              <div>
                <h2 className="text-sm font-bold text-white">وحدات MOSTAFA CONTROL الأساسية (11 وحدة)</h2>
                <p className="text-[11px] text-slate-400 mt-0.5">اضغط على أي وحدة للانتقال الفوري إليها داخل المنصة.</p>
              </div>
              <span className="font-mono text-[10px] text-slate-500" dir="ltr">CONTROL PLANE</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {data.controlModules.map((mod) => {
                const target = moduleToDest(mod.id);
                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => {
                      if (target === "terminal") onOpenTerminal();
                      else onNavigate(target);
                    }}
                    className="group text-right rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3.5 transition-colors cursor-pointer space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-white truncate">{mod.labelAr}</span>
                      <span className={`font-mono text-[10px] font-semibold shrink-0 ${statusBadgeClass(mod.status)}`} dir="ltr">
                        {mod.status}
                      </span>
                    </div>
                    <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                      {mod.name}
                    </div>
                    <div className="flex items-center gap-1 text-[10px] text-cyan-400/90 group-hover:text-cyan-300 pt-0.5">
                      <span>فتح الوحدة</span>
                      <ArrowLeft className="w-3 h-3" />
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* ARTEX 5-Layer Honesty Architecture + Persistent Local Store */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <section className="xl:col-span-7 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
              <div className="flex items-center gap-2 border-b border-[#1f2b3c] pb-3">
                <Layers className="w-4 h-4 text-red-500" />
                <div>
                  <h2 className="text-sm font-bold text-white">معمارية ARTEX ذات الـ 5 طبقات (بشفافية تنفيذية)</h2>
                  <p className="text-[11px] text-slate-400">فصل صريح بين الطبقات الفعالة داخل المتصفح والطبقات التي تتطلب Docker على Kali.</p>
                </div>
              </div>
              <div className="space-y-2.5">
                {data.artexLayers.map((l) => (
                  <div key={l.layer} className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <div className="text-xs font-semibold text-white">
                        <span className="font-mono text-cyan-400 ml-2" dir="ltr">{l.layer}</span>
                        {l.titleAr}
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{l.detail}</p>
                    </div>
                    <div className="text-left sm:text-right shrink-0" dir="ltr">
                      <div className={`font-mono text-[10px] font-bold ${statusBadgeClass(l.status)}`}>{l.status}</div>
                      <div className="font-mono text-[10px] text-slate-500">{l.mode}</div>
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section className="xl:col-span-5 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
              <div className="flex items-center gap-2 border-b border-[#1f2b3c] pb-3">
                <HardDrive className="w-4 h-4 text-cyan-400" />
                <div>
                  <h2 className="text-sm font-bold text-white">التخزين المحلي الدائم على القرص</h2>
                  <p className="text-[11px] font-mono text-slate-500" dir="ltr">{data.persistentStore.dataDir}</p>
                </div>
              </div>
              <div className="space-y-2 text-xs">
                {data.persistentStore.files.length === 0 ? (
                  <div className="text-slate-500 py-4 text-center">لم تُنشأ ملفات تخزين بعد.</div>
                ) : (
                  data.persistentStore.files.map((f) => (
                    <div key={f.name} className="rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2.5 flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-slate-200 truncate" dir="ltr">{f.name}</span>
                      <span className="font-mono text-[10px] text-cyan-400 shrink-0 tabular-nums" dir="ltr">
                        {(f.sizeBytes / 1024).toFixed(1)} KB
                      </span>
                    </div>
                  ))
                )}
              </div>
              <div className="pt-2 border-t border-[#1f2b3c] flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate({ type: "tab", tab: "rag" })}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-xs text-slate-200 cursor-pointer"
                >
                  <Database className="w-3.5 h-3.5 text-cyan-400" />
                  <span>فتح RAG</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate({ type: "tab", tab: "containers" })}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-xs text-slate-200 cursor-pointer"
                >
                  <Box className="w-3.5 h-3.5 text-cyan-400" />
                  <span>مركز الحاويات</span>
                </button>
                <button
                  type="button"
                  onClick={onOpenTerminal}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-emerald-500/50 text-xs text-emerald-300 cursor-pointer"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>JR7 TERMINAL</span>
                </button>
              </div>
            </section>
          </div>

          {/* 14 Unified Cybersecurity Engines Registry */}
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2b3c] pb-3">
              <div>
                <h2 className="text-sm font-bold text-white">سجل محركات الأمن السيبراني الموحدة (14 محركاً)</h2>
                <p className="text-[11px] text-slate-400">حالة حقيقية لكل محرك دون ادّعاء اكتمال ميزات لم تُبنَ أو تتطلب Docker محلي.</p>
              </div>
              <div className="font-mono text-[11px] text-slate-400 tabular-nums" dir="ltr">
                {data.enginesSummary.implemented} IMPLEMENTED · {data.enginesSummary.partial} PARTIAL · {data.enginesSummary.planned} PLANNED
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-right border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2b3c] text-slate-400">
                    <th className="py-2 px-3">#</th>
                    <th className="py-2 px-3">المحرك</th>
                    <th className="py-2 px-3">الحالة</th>
                    <th className="py-2 px-3">العزل</th>
                    <th className="py-2 px-3">الموقع الفعلي</th>
                    <th className="py-2 px-3">دليل التنفيذ</th>
                  </tr>
                </thead>
                <tbody>
                  {data.engines.map((eng) => (
                    <tr key={eng.id} className="border-b border-[#1f2b3c]/60 hover:bg-white/[0.02]">
                      <td className="py-2.5 px-3 font-mono text-slate-500 tabular-nums">{String(eng.id).padStart(2, "0")}</td>
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-white">{eng.labelAr}</div>
                        <div className="font-mono text-[10px] text-slate-500" dir="ltr">{eng.name}</div>
                      </td>
                      <td className={`py-2.5 px-3 font-mono text-[10px] font-bold whitespace-nowrap ${statusBadgeClass(eng.status)}`} dir="ltr">
                        {eng.status}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[10px] text-slate-400 whitespace-nowrap" dir="ltr">
                        {eng.isolation}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[10px] text-cyan-300/90 whitespace-nowrap" dir="ltr">
                        {eng.location}
                      </td>
                      <td className="py-2.5 px-3 text-[11px] text-slate-400 max-w-sm">
                        {eng.evidenceNote}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
