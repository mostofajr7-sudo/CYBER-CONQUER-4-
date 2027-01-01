import { useMemo, useState } from "react";
import { Download, History, Search } from "lucide-react";
import type { AuditLogEntry } from "../types/conquer";

interface AuditLogViewProps {
  logs: AuditLogEntry[];
  onClearLogs: () => void;
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function AuditLogView({ logs, onClearLogs }: AuditLogViewProps) {
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [actorFilter, setActorFilter] = useState("ALL");
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((entry) => {
      if (decisionFilter !== "ALL" && entry.decision !== decisionFilter)
        return false;
      if (actorFilter !== "ALL" && entry.actor !== actorFilter) return false;
      if (!q) return true;
      return (
        entry.action.toLowerCase().includes(q) ||
        entry.target.toLowerCase().includes(q) ||
        entry.detail.toLowerCase().includes(q) ||
        entry.source.toLowerCase().includes(q)
      );
    });
  }, [logs, decisionFilter, actorFilter, query]);

  const handleExportCsv = () => {
    const esc = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
    const header = "timestamp,actor,action,decision,target,detail,source";
    const rows = filtered.map((l) =>
      [l.timestamp, l.actor, l.action, l.decision, l.target, l.detail, l.source]
        .map(esc)
        .join(",")
    );
    downloadFile(
      `conquer4-audit-${new Date().toISOString().slice(0, 10)}.csv`,
      [header, ...rows].join("\n"),
      "text/csv;charset=utf-8"
    );
  };

  const handleExportJson = () => {
    downloadFile(
      `conquer4-audit-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(filtered, null, 2),
      "application/json;charset=utf-8"
    );
  };

  return (
    <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#232834] pb-4">
        <div className="flex items-center gap-2">
          <History className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              مركز التدقيق وسجل العمليات ({filtered.length})
            </h2>
            <p className="text-[11px] text-slate-400">
              توثيق زمني لكل قرار من فاحص النطاق، المحللات، المنسّق، وسلسلة الحيازة.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-200 text-xs cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-200 text-xs cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            onClick={onClearLogs}
            className="px-3 py-1.5 rounded-lg border border-[#232834] text-slate-400 hover:text-red-400 text-xs cursor-pointer"
          >
            مسح السجل
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute right-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="تصفية بالهدف أو التفاصيل..."
            className="rounded-lg border border-[#232834] bg-[#050608] pr-9 pl-3 py-1.5 text-xs text-white focus:outline-none focus:border-red-500/60 w-56"
          />
        </div>

        <select
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-1.5 text-xs text-slate-200 font-mono"
        >
          <option value="ALL">Decision: ALL</option>
          <option value="allow">allow</option>
          <option value="deny">deny</option>
          <option value="warn">warn</option>
          <option value="info">info</option>
          <option value="error">error</option>
        </select>

        <select
          value={actorFilter}
          onChange={(e) => setActorFilter(e.target.value)}
          className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-1.5 text-xs text-slate-200 font-mono"
        >
          <option value="ALL">Actor: ALL</option>
          <option value="scope_checker">scope_checker</option>
          <option value="parser">parser</option>
          <option value="orchestrator">orchestrator</option>
          <option value="worker">worker</option>
          <option value="forensics">forensics</option>
          <option value="human">human</option>
          <option value="system">system</option>
        </select>
      </div>

      <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
        <table className="w-full text-xs text-right border-collapse">
          <thead>
            <tr className="border-b border-[#232834] text-slate-400">
              <th className="py-2.5 px-3">الوقت</th>
              <th className="py-2.5 px-3">الفاعل</th>
              <th className="py-2.5 px-3">الإجراء</th>
              <th className="py-2.5 px-3">القرار</th>
              <th className="py-2.5 px-3">الهدف</th>
              <th className="py-2.5 px-3">التفاصيل</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((l) => (
              <tr
                key={l.id}
                className="border-b border-[#232834]/60 hover:bg-white/[0.02]"
              >
                <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap" dir="ltr">
                  {l.timestamp.slice(11, 19)}
                </td>
                <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300" dir="ltr">
                  {l.actor}
                </td>
                <td className="py-2.5 px-3 font-mono text-[11px] text-white" dir="ltr">
                  {l.action}
                </td>
                <td
                  className={`py-2.5 px-3 font-mono text-[11px] font-semibold uppercase ${
                    l.decision === "allow"
                      ? "text-emerald-400"
                      : l.decision === "deny" || l.decision === "error"
                      ? "text-red-400"
                      : l.decision === "warn"
                      ? "text-amber-400"
                      : "text-slate-400"
                  }`}
                >
                  {l.decision}
                </td>
                <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300" dir="ltr">
                  {l.target}
                </td>
                <td className="py-2.5 px-3 text-slate-400 max-w-sm">
                  {l.detail}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
