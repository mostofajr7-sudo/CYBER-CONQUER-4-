import { useState } from "react";
import {
  CheckCircle2,
  GitMerge,
  Play,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { WorkflowRunRecord } from "../types/chat";
import type { AuditLogEntry, ParsedYamlScope } from "../types/conquer";
import { evaluateIndependentScope } from "../utils/securityGuards";

interface WorkflowAutomationViewProps {
  emergencyStop: boolean;
  parsedScope: ParsedYamlScope;
  runs: WorkflowRunRecord[];
  onAddRun: (run: WorkflowRunRecord) => void;
  onUpdateRun: (id: string, run: WorkflowRunRecord) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  counts: {
    assets: number;
    nmapHosts: number;
    evidences: number;
    codeReviews: number;
    findings: number;
    kevCount: number;
  };
}

export function WorkflowAutomationView({
  emergencyStop,
  parsedScope,
  runs,
  onAddRun,
  onUpdateRun,
  onLogAudit,
  counts,
}: WorkflowAutomationViewProps) {
  const [title, setTitle] = useState("دورة تقييم دفاعي قياسية للمختبر");
  const [target, setTarget] = useState("192.168.10.10");

  const handleLaunchWorkflow = () => {
    if (emergencyStop || !target.trim()) return;
    const scopeCheck = evaluateIndependentScope(target, parsedScope);
    const run: WorkflowRunRecord = {
      id: `wf-${Date.now()}`,
      title: title.trim() || "دورة عمل دفاعية",
      target: target.trim(),
      startedAt: new Date().toISOString(),
      status: scopeCheck.allowed ? "awaiting_approval" : "blocked",
      safetyNote: scopeCheck.reason,
      stages: [
        {
          name: "1. Assessment Approval & Safety Gate",
          state: scopeCheck.allowed ? "done" : "blocked",
          summary: scopeCheck.allowed
            ? "الهدف داخل النطاق — بانتظار موافقة المشغّل."
            : scopeCheck.reason,
        },
        {
          name: "2. Intelligent Tool Dispatcher",
          state: scopeCheck.allowed ? "active" : "pending",
          summary: "ربط أدوات القراءة الدفاعية من Tool Registry فقط.",
        },
        {
          name: "3. Central Result Collector",
          state: "pending",
          summary: `المتوفر حالياً: ${counts.nmapHosts} Nmap · ${counts.evidences} HTTP · ${counts.codeReviews} كود`,
        },
        {
          name: "4. Cross-Engine Intelligence",
          state: "pending",
          summary: `تقارب ${counts.assets} أصل و${counts.kevCount} ثغرة KEV محفوظة.`,
        },
        {
          name: "5. Automatic Report Builder",
          state: "pending",
          summary: `جاهز لتوليد تقرير 14 قسماً (${counts.findings} نتيجة).`,
        },
      ],
    };
    onAddRun(run);
    onLogAudit({
      actor: "scope_checker",
      action: "workflow_launch",
      decision: scopeCheck.allowed ? "warn" : "deny",
      target: run.target,
      detail: `${run.title} — ${run.status}`,
      source: "WorkflowAutomation",
    });
  };

  const handleApproveAndCollect = (run: WorkflowRunRecord) => {
    if (emergencyStop || run.status === "blocked") return;
    const updated: WorkflowRunRecord = {
      ...run,
      status: "completed",
      stages: run.stages.map((st, idx) => ({
        ...st,
        state: "done",
        summary:
          idx === 1
            ? "تمت الموافقة البشرية وتجهيز خطة القراءة الدفاعية."
            : idx === 2
            ? `تم جمع ${counts.nmapHosts} مضيف Nmap و${counts.evidences} دليل HTTP و${counts.codeReviews} مراجعة كود.`
            : idx === 3
            ? `تم ربط الأدلة وتحديث أولوية ${counts.findings} نتيجة.`
            : idx === 4
            ? "المسودة جاهزة في تبويب «التقارير (AR/EN)»."
            : st.summary,
      })),
    };
    onUpdateRun(run.id, updated);
    onLogAudit({
      actor: "human",
      action: "workflow_approved_collected",
      decision: "allow",
      target: run.target,
      detail: "اعتماد بشري لجمع النتائج المركزية وتجهيز التقرير.",
      source: "WorkflowAutomation",
    });
  };

  return (
    <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#232834] pb-4">
        <div className="flex items-center gap-2">
          <GitMerge className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              سير العمل التلقائي المقيد ببوابات الأمان (Autonomous Workflow)
            </h2>
            <p className="text-[11px] text-slate-400">
              يوزّع خطة القراءة ويجمع نتائج جميع المحركات ويجهّز التقرير فقط بعد
              اجتياز فاحص النطاق والموافقة البشرية.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-1.5 text-xs text-white w-52"
          />
          <input
            dir="ltr"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-1.5 text-xs font-mono text-white w-36"
          />
          <button
            type="button"
            onClick={handleLaunchWorkflow}
            disabled={emergencyStop}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>بدء مسار التقييم</span>
          </button>
        </div>
      </div>

      {runs.length === 0 ? (
        <div className="py-10 text-center text-xs text-slate-500">
          لم يتم إطلاق مسار عمل بعد. أدخل هدفاً مصرحاً به واضغط «بدء مسار التقييم».
        </div>
      ) : (
        <div className="space-y-4">
          {runs.map((run) => {
            const doneCount = run.stages.filter((s) => s.state === "done").length;
            const pct = Math.round((doneCount / run.stages.length) * 100);
            return (
              <div
                key={run.id}
                className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      {run.title} ·{" "}
                      <span className="font-mono text-red-400" dir="ltr">
                        {run.target}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
                      PROGRESS {pct}% · {run.status.toUpperCase()}
                    </div>
                  </div>
                  {run.status === "awaiting_approval" && (
                    <button
                      type="button"
                      disabled={emergencyStop}
                      onClick={() => handleApproveAndCollect(run)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/30 text-xs font-medium cursor-pointer"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>موافقة بشرية وجمع النتائج</span>
                    </button>
                  )}
                  {run.status === "blocked" && (
                    <span className="inline-flex items-center gap-1 text-xs text-red-400">
                      <ShieldAlert className="w-3.5 h-3.5" />
                      محظور بالنطاق
                    </span>
                  )}
                </div>

                <div className="h-1.5 w-full rounded bg-[#0C0E13] overflow-hidden">
                  <div
                    className={`h-full transition-all ${
                      run.status === "blocked" ? "bg-red-600" : "bg-emerald-500"
                    }`}
                    style={{ width: `${pct}%` }}
                  />
                </div>

                <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
                  {run.stages.map((st) => (
                    <div
                      key={st.name}
                      className="rounded border border-[#232834] bg-[#0C0E13] p-2.5 space-y-1 text-[11px]"
                    >
                      <div className="flex items-center justify-between gap-1 text-slate-200 font-medium">
                        <span className="truncate">{st.name}</span>
                        {st.state === "done" && (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        )}
                      </div>
                      <div className="text-[10px] text-slate-400 leading-relaxed">
                        {st.summary}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
