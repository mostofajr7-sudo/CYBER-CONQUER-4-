import { useMemo, useState } from "react";
import { Layers, Search } from "lucide-react";
import { MASTER_CAPABILITY_CATALOG_143 } from "../data/masterCatalog143";
import type { ComponentLifecycleStatus } from "../types/conquer";

const STATUS_STYLE: Record<ComponentLifecycleStatus, string> = {
  IMPLEMENTED: "text-emerald-400",
  INTEGRATED: "text-emerald-300",
  VERIFIED: "text-red-400",
  TESTED: "text-sky-400",
  PLANNED: "text-amber-400",
  PROPOSED: "text-slate-400",
  BLOCKED: "text-rose-500",
};

export function CapabilityMatrix76View() {
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [query, setQuery] = useState("");

  const stats = useMemo(() => {
    const active = MASTER_CAPABILITY_CATALOG_143.filter(
      (i) =>
        i.status === "IMPLEMENTED" ||
        i.status === "INTEGRATED" ||
        i.status === "VERIFIED"
    ).length;
    const roadmap = MASTER_CAPABILITY_CATALOG_143.length - active;
    return { total: MASTER_CAPABILITY_CATALOG_143.length, active, roadmap };
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return MASTER_CAPABILITY_CATALOG_143.filter((item) => {
      if (statusFilter !== "ALL" && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.layer.toLowerCase().includes(q) ||
        item.location.toLowerCase().includes(q) ||
        item.note.toLowerCase().includes(q) ||
        String(item.num) === q
      );
    });
  }, [statusFilter, query]);

  return (
    <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#232834] pb-4">
        <div className="flex items-center gap-2">
          <Layers className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              مصفوفة الحالة الموحّدة — جميع الإضافات ({stats.total})
            </h2>
            <p className="text-[11px] text-slate-400 font-mono tabular-nums">
              {stats.active} مفعّل/موثق فعلياً · {stats.roadmap} مخطط لخارطة الطريق (بدون ادّعاءات مزيفة)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute right-3 top-1/2 -translate-y-1/2" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="بحث في 143 قدرة..."
              className="rounded-lg border border-[#232834] bg-[#050608] pr-9 pl-3 py-1.5 text-xs text-white focus:outline-none focus:border-red-500/60 w-48"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1 text-[10px]">
            {["ALL", "IMPLEMENTED", "INTEGRATED", "VERIFIED", "PLANNED", "PROPOSED"].map(
              (st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-1 rounded cursor-pointer font-mono ${
                    statusFilter === st
                      ? "bg-red-600/20 text-red-300 border border-red-500/40"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  {st}
                </button>
              )
            )}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto max-h-[560px] overflow-y-auto">
        <table className="w-full text-xs text-right border-collapse">
          <thead className="sticky top-0 bg-[#0C0E13]">
            <tr className="border-b border-[#232834] text-slate-400">
              <th className="py-2.5 px-2.5 w-10">#</th>
              <th className="py-2.5 px-3">القدرة / الإضافة</th>
              <th className="py-2.5 px-3">الطبقة</th>
              <th className="py-2.5 px-3">الحالة</th>
              <th className="py-2.5 px-3">الموقع</th>
              <th className="py-2.5 px-3">ملاحظة الصدق الفني</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((item) => (
              <tr
                key={item.num}
                className="border-b border-[#232834]/60 hover:bg-white/[0.02]"
              >
                <td className="py-2.5 px-2.5 font-mono text-slate-500 tabular-nums">
                  {item.num}
                </td>
                <td className="py-2.5 px-3 font-mono font-semibold text-white" dir="ltr">
                  {item.name}
                </td>
                <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                  {item.layer}
                </td>
                <td
                  className={`py-2.5 px-3 font-mono font-semibold whitespace-nowrap ${STATUS_STYLE[item.status]}`}
                  dir="ltr"
                >
                  {item.status}
                </td>
                <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                  {item.location}
                </td>
                <td className="py-2.5 px-3 text-slate-400 max-w-sm">
                  {item.note}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
