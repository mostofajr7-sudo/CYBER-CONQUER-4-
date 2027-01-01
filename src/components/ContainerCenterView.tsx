import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Box,
  Download,
  Loader2,
  Lock,
  RefreshCw,
  Shield,
} from "lucide-react";

interface ContainerServiceSpec {
  id: string;
  name: string;
  group: string;
  version: string;
  runtimeMode: "in_app_active" | "compose_ready" | "planned";
  descriptionAr: string;
  dependencies: string[];
  networkZone: "internal_isolated" | "egress_restricted" | "local_only";
  leastPrivilege: {
    nonRootUser: string;
    readOnlyRootFs: boolean;
    noNewPrivileges: boolean;
    memoryLimit: string;
    cpuLimit: string;
  };
  requiresApproval: boolean;
  healthEndpoint: string;
}

interface ContainersResponse {
  dockerDaemonConnected: boolean;
  honestyNote: string;
  services: ContainerServiceSpec[];
}

function runtimeLabel(mode: ContainerServiceSpec["runtimeMode"]): { text: string; cls: string } {
  if (mode === "in_app_active") return { text: "IN_APP ACTIVE", cls: "text-emerald-400" };
  if (mode === "compose_ready") return { text: "COMPOSE READY", cls: "text-cyan-400" };
  return { text: "PLANNED", cls: "text-slate-400" };
}

export function ContainerCenterView() {
  const [data, setData] = useState<ContainersResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadContainers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/containers");
      const json = (await res.json()) as ContainersResponse & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذر تحميل سجل الحاويات.");
      setData(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "خطأ أثناء قراءة سجل الحاويات.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadContainers();
  }, [loadContainers]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.22em] text-cyan-400" dir="ltr">
            CONTAINER & TOOL ECOSYSTEM — LEAST PRIVILEGE
          </div>
          <h1 className="text-xl font-bold text-white">
            مركز الحاويات والأدوات المعزولة (10 مجموعات)
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            تصميم عزل منطقي وأمني بأقل الصلاحيات لتشغيل أدوات CYBER CONQUER 4 محلياً على Kali Linux عبر Docker Compose (بدون تشغيل privileged أو كشف منافذ للإنترنت العام).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadContainers()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-xs text-slate-200 cursor-pointer"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" /> : <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />}
            <span>تحديث</span>
          </button>
          <a
            href="/api/conquer/containers/compose"
            download="docker-compose.conquer4.yml"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>تنزيل docker-compose.yml</span>
          </a>
        </div>
      </section>

      {/* Honesty Banner */}
      {data && (
        <section className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-4 flex items-start gap-3 text-xs text-amber-100">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-bold">
              Docker Daemon: {data.dockerDaemonConnected ? "متصل" : "غير متصل في بيئة المعاينة السحابية"}
            </div>
            <p className="text-amber-200/85 leading-relaxed">{data.honestyNote}</p>
          </div>
        </section>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-xs text-red-200">
          {error}
        </div>
      )}

      {loading && !data && (
        <div className="py-10 text-center text-xs text-slate-400">جاري تحميل مواصفات الحاويات...</div>
      )}

      {data && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {data.services.map((svc) => {
            const rt = runtimeLabel(svc.runtimeMode);
            return (
              <article
                key={svc.id}
                className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-3"
              >
                <div className="flex items-start justify-between gap-2 border-b border-[#1f2b3c] pb-2.5">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <div className="w-8 h-8 rounded-lg border border-[#1f2b3c] bg-[#070b11] flex items-center justify-center shrink-0">
                      <Box className="w-4 h-4 text-cyan-400" />
                    </div>
                    <div className="min-w-0">
                      <h3 className="text-xs font-bold text-white truncate">{svc.group}</h3>
                      <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                        {svc.name} · v{svc.version}
                      </div>
                    </div>
                  </div>
                  <span className={`font-mono text-[10px] font-bold shrink-0 ${rt.cls}`} dir="ltr">
                    {rt.text}
                  </span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{svc.descriptionAr}</p>

                <div className="grid grid-cols-2 gap-2 text-[10px] font-mono bg-[#070b11] border border-[#1f2b3c] rounded-lg p-2.5" dir="ltr">
                  <div className="flex items-center gap-1.5 text-slate-300">
                    <Lock className="w-3 h-3 text-emerald-400 shrink-0" />
                    <span>user: {svc.leastPrivilege.nonRootUser}</span>
                  </div>
                  <div className="flex items-center gap-1.5 text-slate-300">
                    <Shield className="w-3 h-3 text-cyan-400 shrink-0" />
                    <span>ro_fs: {String(svc.leastPrivilege.readOnlyRootFs)}</span>
                  </div>
                  <div className="text-slate-400">mem: {svc.leastPrivilege.memoryLimit}</div>
                  <div className="text-slate-400">cpu: {svc.leastPrivilege.cpuLimit}</div>
                  <div className="text-slate-400 col-span-2 truncate">
                    net: {svc.networkZone} · no-new-priv: {String(svc.leastPrivilege.noNewPrivileges)}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-500">
                  <span className="font-mono truncate" dir="ltr">
                    deps: {svc.dependencies.join(", ") || "none"}
                  </span>
                  <span className={svc.requiresApproval ? "text-amber-400" : "text-emerald-400"}>
                    {svc.requiresApproval ? "يتطلب موافقة بشرية" : "قراءة/تحليل آمن"}
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
