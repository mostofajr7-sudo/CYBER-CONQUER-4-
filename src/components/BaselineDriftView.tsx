import { useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, GitCompare, Save } from "lucide-react";
import type { AuditLogEntry, NmapHostRecord } from "../types/conquer";
import type { SecurityBaseline } from "../types/expansion";
import { computeBaselineDrift } from "../utils/cryptoVault";

interface BaselineDriftViewProps {
  currentHosts: NmapHostRecord[];
  baseline: SecurityBaseline | null;
  onSaveBaseline: (b: SecurityBaseline) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

export function BaselineDriftView({
  currentHosts,
  baseline,
  onSaveBaseline,
  onLogAudit,
}: BaselineDriftViewProps) {
  const [name, setName] = useState("Lab Baseline v1");

  const drifts = useMemo(
    () => (baseline ? computeBaselineDrift(baseline.hosts, currentHosts) : []),
    [baseline, currentHosts]
  );

  const handleSave = () => {
    const snap: SecurityBaseline = {
      id: `bsl-${Date.now()}`,
      name: name.trim() || "Security Baseline",
      capturedAt: new Date().toISOString(),
      hosts: JSON.parse(JSON.stringify(currentHosts)) as NmapHostRecord[],
    };
    onSaveBaseline(snap);
    onLogAudit({
      actor: "system",
      action: "save_security_baseline",
      decision: "info",
      target: `${snap.hosts.length} hosts`,
      detail: `تم حفظ خط الأساس الأمني: ${snap.name}`,
      source: "BaselineDrift",
    });
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232834] pb-3">
          <div className="flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-red-500" />
            <div>
              <h2 className="text-sm font-semibold text-white">
                إدارة خط الأساس وكشف انحراف الإعدادات (Baseline & Drift Detection)
              </h2>
              <p className="text-[11px] text-slate-400">
                احفظ لقطة Nmap الحالية كخط أساس معتمد، وسيكتشف المحرك الحتمي أي
                مضيف أو منفذ أو إصدار جديد أو متغير تلقائياً.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-1.5 text-xs text-white"
              placeholder="اسم خط الأساس"
            />
            <button
              type="button"
              onClick={handleSave}
              disabled={currentHosts.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" />
              <span>حفظ خط الأساس ({currentHosts.length})</span>
            </button>
          </div>
        </div>

        {!baseline ? (
          <div className="py-10 text-center text-xs text-slate-500">
            لم يتم حفظ خط أساس بعد. احفظ لقطة Nmap الحالية ثم عدّل مخرجات الفحص في
            تبويب «محلل Nmap» لرصد الانحرافات تلقائياً.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
              <span>
                خط الأساس النشط:{" "}
                <strong className="text-white">{baseline.name}</strong> (
                {baseline.hosts.length} مضيف)
              </span>
              <span className="font-mono text-[11px] text-slate-500" dir="ltr">
                {baseline.capturedAt.slice(0, 19).replace("T", " ")} UTC
              </span>
            </div>

            {drifts.length === 0 ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-4 text-xs text-emerald-300 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>
                  لا يوجد انحراف (Zero Drift): حالة مضيفات ومنافذ Nmap الحالية
                  مطابقة تماماً لخط الأساس.
                </span>
              </div>
            ) : (
              <div className="space-y-2">
                {drifts.map((d) => (
                  <div
                    key={d.id}
                    className="rounded-lg border border-[#232834] bg-[#050608] p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="flex items-center gap-2 text-slate-200">
                      <AlertTriangle
                        className={`w-4 h-4 shrink-0 ${
                          d.severity === "high"
                            ? "text-red-400"
                            : d.severity === "medium"
                            ? "text-amber-400"
                            : "text-slate-400"
                        }`}
                      />
                      <span>{d.detail}</span>
                    </div>
                    <span className="font-mono text-[10px] text-slate-400 uppercase" dir="ltr">
                      {d.type} · {d.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
