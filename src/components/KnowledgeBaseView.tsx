import { useMemo, useState } from "react";
import { BookOpen, Search } from "lucide-react";
import { CIS_COMPLIANCE_ENTRIES } from "../data/capabilityCatalog";
import { LOCAL_KNOWLEDGE_BASE } from "../data/conquerKnowledge";
import type { KnowledgeBaseEntry } from "../types/conquer";

const ALL_KB_ENTRIES: KnowledgeBaseEntry[] = [
  ...LOCAL_KNOWLEDGE_BASE,
  ...CIS_COMPLIANCE_ENTRIES,
];

const CATEGORIES: Array<"ALL" | KnowledgeBaseEntry["category"]> = [
  "ALL",
  "MITRE",
  "CWE",
  "OWASP",
  "CVSS",
  "NIST",
];

export function KnowledgeBaseView() {
  const [category, setCategory] =
    useState<"ALL" | KnowledgeBaseEntry["category"]>("ALL");
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return ALL_KB_ENTRIES.filter((entry) => {
      if (category !== "ALL" && entry.category !== category) return false;
      if (!q) return true;
      return (
        entry.code.toLowerCase().includes(q) ||
        entry.titleAr.toLowerCase().includes(q) ||
        entry.titleEn.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.mitigation.toLowerCase().includes(q)
      );
    });
  }, [category, query]);

  return (
    <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#232834] pb-4">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              قاعدة المعرفة المحلية (Offline Knowledge Base)
            </h2>
            <p className="text-[11px] text-slate-400">
              مراجع منظمة وموثقة الإصدار لـ MITRE ATT&CK و CWE و OWASP و CVSS و NIST تعمل بدون إنترنت.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute right-3 top-1/2 -translate-y-1/2" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="بحث بالمعرّف أو العنوان..."
              className="rounded-lg border border-[#232834] bg-[#050608] pr-9 pl-3 py-1.5 text-xs text-white focus:outline-none focus:border-red-500/60 w-56"
            />
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-[#050608] border border-[#232834]">
            {CATEGORIES.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`px-2.5 py-1 rounded text-[11px] font-mono cursor-pointer ${
                  category === cat
                    ? "bg-red-600/20 text-red-300"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {filtered.map((entry) => (
          <article
            key={entry.id}
            className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-2.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-red-400" dir="ltr">
                {entry.category} · {entry.code}
              </span>
              <span className="font-mono text-[10px] text-slate-500" dir="ltr">
                {entry.source} ({entry.version})
              </span>
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                {entry.titleAr}
              </h3>
              <div className="text-[11px] font-mono text-slate-400" dir="ltr">
                {entry.titleEn}
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              {entry.summary}
            </p>
            <div className="pt-2 border-t border-[#232834] text-[11px] text-emerald-300/90 leading-relaxed">
              الضبط الدفاعي: {entry.mitigation}
            </div>
          </article>
        ))}
      </div>

      {filtered.length === 0 && (
        <div className="py-12 text-center text-xs text-slate-500">
          لا توجد نتائج مطابقة للبحث في قاعدة المعرفة المحلية.
        </div>
      )}
    </section>
  );
}
