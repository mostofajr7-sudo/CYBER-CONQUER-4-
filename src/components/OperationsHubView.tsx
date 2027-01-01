import { useState } from "react";
import {
  Activity,
  Briefcase,
  CheckCircle2,
  ListTodo,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import type {
  EngagementRecord,
  HealthSnapshot,
  QueueTask,
} from "../types/expansion";

interface OperationsHubViewProps {
  emergencyStop: boolean;
  engagements: EngagementRecord[];
  activeEngagementId: string;
  onSelectEngagement: (id: string) => void;
  onAddEngagement: (rec: EngagementRecord) => void;
  tasks: QueueTask[];
  onAddTask: (task: QueueTask) => void;
  onUpdateTaskStatus: (id: string, status: QueueTask["status"]) => void;
  onDeleteTask: (id: string) => void;
  pipelineStats: {
    scopeValid: boolean;
    assets: number;
    nmapHosts: number;
    evidences: number;
    codeReviews: number;
    findings: number;
    validatedFindings: number;
    reports: number;
  };
}

export function OperationsHubView({
  emergencyStop,
  engagements,
  activeEngagementId,
  onSelectEngagement,
  onAddEngagement,
  tasks,
  onAddTask,
  onUpdateTaskStatus,
  onDeleteTask,
  pipelineStats,
}: OperationsHubViewProps) {
  // Engagement form
  const [engName, setEngName] = useState("");
  const [engRef, setEngRef] = useState("ENG-2026-02");
  const [engScope, setEngScope] = useState("192.168.10.0/24");

  // Task form
  const [taskTitle, setTaskTitle] = useState("");
  const [taskEngine, setTaskEngine] = useState("Nmap Parser");
  const [taskTarget, setTaskTarget] = useState("192.168.10.10");

  // Live Health Snapshot
  const [health, setHealth] = useState<HealthSnapshot | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);

  const handleCreateEngagement = () => {
    if (!engName.trim()) return;
    const rec: EngagementRecord = {
      id: `eng-${Date.now()}`,
      name: engName.trim(),
      reference: engRef.trim() || "ENG-CUSTOM",
      owner: "MOSTOFAJR7",
      scopeSummary: engScope.trim() || "غير محدد",
      status: "active",
      createdAt: new Date().toISOString(),
    };
    onAddEngagement(rec);
    onSelectEngagement(rec.id);
    setEngName("");
  };

  const handleCreateTask = () => {
    if (!taskTitle.trim()) return;
    onAddTask({
      id: `tsk-${Date.now()}`,
      title: taskTitle.trim(),
      engine: taskEngine,
      target: taskTarget.trim() || "عام",
      status: emergencyStop ? "stopped" : "queued",
      requiresApproval: taskEngine === "Nmap Parser",
      createdAt: new Date().toISOString(),
      note: "",
    });
    setTaskTitle("");
  };

  const handleCheckHealth = async () => {
    setHealthLoading(true);
    try {
      const res = await fetch("/api/conquer/health");
      if (!res.ok) throw new Error("health error");
      const data = (await res.json()) as HealthSnapshot;
      setHealth(data);
    } catch {
      setHealth({
        checkedAt: new Date().toISOString(),
        serverStatus: "error",
        uptimeSec: 0,
        nodeVersion: "—",
        memoryRssMb: 0,
        geminiConfigured: false,
        kevFeedReachable: false,
        kevFeedCount: 0,
        note: "تعذر الوصول إلى نقطة فحص صحة الخادم.",
      });
    } finally {
      setHealthLoading(false);
    }
  };

  const pipelineStages = [
    {
      label: "1. النطاق YAML",
      value: pipelineStats.scopeValid ? "صالح" : "خطأ",
      done: pipelineStats.scopeValid,
    },
    {
      label: "2. الاكتشاف والأصول",
      value: `${pipelineStats.assets} أصل · ${pipelineStats.nmapHosts} Nmap`,
      done: pipelineStats.assets > 0 || pipelineStats.nmapHosts > 0,
    },
    {
      label: "3. التحليل والأدلة",
      value: `${pipelineStats.evidences} HTTP · ${pipelineStats.codeReviews} كود`,
      done: pipelineStats.evidences > 0 || pipelineStats.codeReviews > 0,
    },
    {
      label: "4. التحقق من النتائج",
      value: `${pipelineStats.validatedFindings}/${pipelineStats.findings}`,
      done: pipelineStats.findings > 0,
    },
    {
      label: "5. التقارير النهائية",
      value: `${pipelineStats.reports} تقرير`,
      done: pipelineStats.reports > 0,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Live Assessment Pipeline */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#232834] pb-3">
          <h2 className="text-sm font-semibold text-white">
            مسار التقييم الحي (Live Assessment Pipeline)
          </h2>
          {emergencyStop && (
            <span className="text-xs font-mono text-red-400 font-semibold">
              EMERGENCY STOP ACTIVE
            </span>
          )}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {pipelineStages.map((st) => (
            <div
              key={st.label}
              className="rounded-lg border border-[#232834] bg-[#050608] p-3.5 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                <span>{st.label}</span>
                <CheckCircle2
                  className={`w-3.5 h-3.5 ${
                    st.done ? "text-emerald-400" : "text-slate-600"
                  }`}
                />
              </div>
              <div className="text-xs font-mono text-white tabular-nums">
                {st.value}
              </div>
            </div>
          ))}
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Engagement Manager */}
        <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
            <Briefcase className="w-4 h-4 text-red-500" />
            <h3 className="text-sm font-semibold text-white">
              مدير المشاريع (Engagement Manager)
            </h3>
          </div>
          <div className="space-y-2">
            {engagements.map((eng) => (
              <button
                key={eng.id}
                type="button"
                onClick={() => onSelectEngagement(eng.id)}
                className={`w-full text-right rounded-lg border p-3 transition-colors cursor-pointer ${
                  eng.id === activeEngagementId
                    ? "bg-red-950/20 border-red-500/50"
                    : "bg-[#050608] border-[#232834] hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between text-xs font-semibold text-white">
                  <span>{eng.name}</span>
                  <span className="font-mono text-[10px] text-red-400" dir="ltr">
                    {eng.reference}
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 mt-1 font-mono" dir="ltr">
                  {eng.scopeSummary}
                </div>
              </button>
            ))}
          </div>

          <div className="pt-3 border-t border-[#232834] space-y-2">
            <input
              value={engName}
              onChange={(e) => setEngName(e.target.value)}
              placeholder="اسم مشروع تقييم جديد..."
              className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                dir="ltr"
                value={engRef}
                onChange={(e) => setEngRef(e.target.value)}
                placeholder="ENG-ID"
                className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs font-mono text-white"
              />
              <input
                dir="ltr"
                value={engScope}
                onChange={(e) => setEngScope(e.target.value)}
                placeholder="Scope CIDR"
                className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <button
              type="button"
              onClick={handleCreateEngagement}
              className="w-full py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>إنشاء وتفعيل المشروع</span>
            </button>
          </div>
        </section>

        {/* Task Queue Manager */}
        <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#232834] pb-3">
            <div className="flex items-center gap-2">
              <ListTodo className="w-4 h-4 text-red-500" />
              <h3 className="text-sm font-semibold text-white">
                طابور المهام (Task Queue — {tasks.length})
              </h3>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
            <input
              value={taskTitle}
              onChange={(e) => setTaskTitle(e.target.value)}
              placeholder="عنوان المهمة..."
              className="sm:col-span-5 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white"
            />
            <select
              value={taskEngine}
              onChange={(e) => setTaskEngine(e.target.value)}
              className="sm:col-span-3 rounded-lg border border-[#232834] bg-[#050608] px-2 py-2 text-xs text-white"
            >
              <option value="Nmap Parser">Nmap Parser</option>
              <option value="HTTP Analyzer">HTTP Analyzer</option>
              <option value="Code Intel">Code Intel</option>
              <option value="CISA KEV">CISA KEV</option>
              <option value="Forensics">Forensics</option>
            </select>
            <input
              dir="ltr"
              value={taskTarget}
              onChange={(e) => setTaskTarget(e.target.value)}
              placeholder="Target"
              className="sm:col-span-2 rounded-lg border border-[#232834] bg-[#050608] px-2.5 py-2 text-xs font-mono text-white"
            />
            <button
              type="button"
              onClick={handleCreateTask}
              className="sm:col-span-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer py-2"
            >
              إضافة
            </button>
          </div>

          <div className="space-y-2 max-h-64 overflow-y-auto">
            {tasks.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                لا توجد مهام في الطابور حالياً.
              </div>
            ) : (
              tasks.map((t) => (
                <div
                  key={t.id}
                  className="rounded-lg border border-[#232834] bg-[#050608] p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div>
                    <div className="text-white font-medium">{t.title}</div>
                    <div className="text-[11px] font-mono text-slate-400" dir="ltr">
                      {t.engine} · {t.target} ·{" "}
                      <span
                        className={
                          t.status === "done"
                            ? "text-emerald-400"
                            : t.status === "stopped"
                            ? "text-red-400"
                            : t.status === "running"
                            ? "text-amber-400"
                            : "text-slate-300"
                        }
                      >
                        {t.status.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={emergencyStop}
                      onClick={() =>
                        onUpdateTaskStatus(
                          t.id,
                          t.status === "running" ? "paused" : "running"
                        )
                      }
                      className="text-slate-300 hover:text-white disabled:opacity-30 cursor-pointer"
                      aria-label="تشغيل/إيقاف"
                    >
                      {t.status === "running" ? (
                        <Pause className="w-3.5 h-3.5" />
                      ) : (
                        <Play className="w-3.5 h-3.5" />
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => onUpdateTaskStatus(t.id, "done")}
                      className="text-emerald-400 hover:text-emerald-300 cursor-pointer text-[11px]"
                    >
                      إنجاز
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteTask(t.id)}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                      aria-label="حذف"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* System, Integration & Resource Health Monitor */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232834] pb-3">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-red-500" />
            <h3 className="text-sm font-semibold text-white">
              مراقب صحة النظام والتكاملات والموارد
            </h3>
          </div>
          <button
            type="button"
            onClick={handleCheckHealth}
            disabled={healthLoading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-xs text-slate-200 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${healthLoading ? "animate-spin" : ""}`} />
            <span>فحص الحالة الحية</span>
          </button>
        </div>

        {!health ? (
          <div className="py-6 text-center text-xs text-slate-500">
            اضغط «فحص الحالة الحية» لقراءة جاهزية الخادم وذاكرة العملية وتكامل الذكاء الاصطناعي.
          </div>
        ) : (
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
            <div className="rounded-lg border border-[#232834] bg-[#050608] p-3">
              <div className="text-[11px] text-slate-500">الخادم</div>
              <div
                className={`font-mono font-semibold mt-1 ${
                  health.serverStatus === "online" ? "text-emerald-400" : "text-red-400"
                }`}
              >
                {health.serverStatus.toUpperCase()}
              </div>
            </div>
            <div className="rounded-lg border border-[#232834] bg-[#050608] p-3">
              <div className="text-[11px] text-slate-500">زمن التشغيل / Node</div>
              <div className="font-mono text-white mt-1 tabular-nums" dir="ltr">
                {health.uptimeSec}s · {health.nodeVersion}
              </div>
            </div>
            <div className="rounded-lg border border-[#232834] bg-[#050608] p-3">
              <div className="text-[11px] text-slate-500">ذاكرة RSS</div>
              <div className="font-mono text-white mt-1 tabular-nums" dir="ltr">
                {health.memoryRssMb} MB
              </div>
            </div>
            <div className="rounded-lg border border-[#232834] bg-[#050608] p-3">
              <div className="text-[11px] text-slate-500">مفتاح الخادم AI</div>
              <div
                className={`font-mono font-semibold mt-1 ${
                  health.geminiConfigured ? "text-emerald-400" : "text-amber-400"
                }`}
              >
                {health.geminiConfigured ? "CONFIGURED" : "MISSING"}
              </div>
            </div>
            <div className="rounded-lg border border-[#232834] bg-[#050608] p-3">
              <div className="text-[11px] text-slate-500">ذاكرة CISA KEV</div>
              <div className="font-mono text-slate-200 mt-1 tabular-nums">
                {health.kevFeedReachable ? `${health.kevFeedCount} CVE` : "غير متزامن"}
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
