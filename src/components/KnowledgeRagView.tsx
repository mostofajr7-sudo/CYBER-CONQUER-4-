import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  BookMarked,
  Database,
  Loader2,
  RefreshCw,
  Search,
  Sparkles,
} from "lucide-react";

interface KnowledgeDoc {
  id: string;
  title: string;
  category: string;
  status: string;
  source: string;
  updatedAt: string;
  tags: string[];
  content: string;
}

interface KnowledgeIndexResponse {
  version: number;
  lastReindexedAt: string;
  totalDocs: number;
  docs: KnowledgeDoc[];
}

interface RagHit {
  doc: KnowledgeDoc;
  score: number;
  matchedTerms: string[];
  snippet: string;
}

interface RagSearchResponse {
  query: string;
  checkedAt: string;
  totalHits: number;
  hits: RagHit[];
  antiHallucinationNote: string;
}

export function KnowledgeRagView() {
  const [index, setIndex] = useState<KnowledgeIndexResponse | null>(null);
  const [loadingIndex, setLoadingIndex] = useState(true);
  const [reindexing, setReindexing] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState("all");

  const [query, setQuery] = useState("MOSTAFA CONTROL");
  const [searching, setSearching] = useState(false);
  const [searchResult, setSearchResult] = useState<RagSearchResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadIndex = useCallback(async () => {
    setLoadingIndex(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/knowledge/index");
      const json = (await res.json()) as KnowledgeIndexResponse & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذر تحميل فهرس المعرفة.");
      setIndex(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "خطأ أثناء قراءة فهرس المعرفة.");
    } finally {
      setLoadingIndex(false);
    }
  }, []);

  useEffect(() => {
    void loadIndex();
  }, [loadIndex]);

  const handleReindex = async () => {
    if (reindexing) return;
    setReindexing(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/knowledge/reindex", { method: "POST" });
      const json = (await res.json()) as KnowledgeIndexResponse & { ok?: boolean; error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذرت إعادة الفهرسة.");
      setIndex(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "فشلت إعادة الفهرسة.");
    } finally {
      setReindexing(false);
    }
  };

  const handleSearch = async (customQuery?: string) => {
    const q = (customQuery ?? query).trim();
    if (!q || searching) return;
    setSearching(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/knowledge/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: q, topK: 6 }),
      });
      const json = (await res.json()) as RagSearchResponse & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "فشل البحث في RAG.");
      setSearchResult(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "خطأ أثناء تنفيذ البحث الدلالي.");
    } finally {
      setSearching(false);
    }
  };

  const categories = useMemo(() => {
    const set = new Set<string>();
    index?.docs.forEach((d) => set.add(d.category));
    return ["all", ...Array.from(set)];
  }, [index]);

  const filteredDocs = useMemo(() => {
    if (!index) return [];
    if (categoryFilter === "all") return index.docs;
    return index.docs.filter((d) => d.category === categoryFilter);
  }, [index, categoryFilter]);

  const sampleQueries = [
    "MOSTAFA CONTROL",
    "GGUF QLoRA",
    "ARTEX layers",
    "Scope Checker",
    "JR7 TERMINAL",
    "CVE OSV GHSA",
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.22em] text-cyan-400" dir="ltr">
            PLATFORM KNOWLEDGE SYSTEM & GROUNDED RAG
          </div>
          <h1 className="text-xl font-bold text-white">
            قاعدة معرفة المنصة ومحرك الاسترجاع RAG
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            فهرس دائم مخزّن على القرص يضم هوية المنصة، القرارات المعمارية، الواجهات البرمجية، المحركات الـ 14، والثغرات المتزامنة. كل نتيجة تُرجع مع مصدرها وتاريخ تحديثها دون اختلاق مكونات غير موجودة.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {index && (
            <div className="px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] text-[11px] font-mono text-slate-300 tabular-nums" dir="ltr">
              v{index.version} · {index.totalDocs} docs
            </div>
          )}
          <button
            type="button"
            onClick={() => void handleReindex()}
            disabled={reindexing}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer"
          >
            {reindexing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
            <span>{reindexing ? "جاري الفهرسة..." : "إعادة الفهرسة"}</span>
          </button>
        </div>
      </section>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-3.5 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* RAG Search Console */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
        <div className="flex items-center gap-2 border-b border-[#1f2b3c] pb-3">
          <Sparkles className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-bold text-white">وحدة البحث الموثّق (Anti-Hallucination RAG Console)</h2>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleSearch();
          }}
          className="flex flex-col sm:flex-row gap-2"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute right-3 top-1/2 -translate-y-1/2" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="اسأل عن أي مكون، قرار معماري، واجهة API، أو ثغرة متزامنة..."
              className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] pr-10 pl-3 py-2.5 text-xs text-white focus:outline-none focus:border-cyan-500/60"
            />
          </div>
          <button
            type="submit"
            disabled={searching || !query.trim()}
            className="inline-flex items-center justify-center gap-1.5 px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer whitespace-nowrap"
          >
            {searching ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
            <span>بحث واسترجاع</span>
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-500 ml-1">استعلامات سريعة:</span>
          {sampleQueries.map((sq) => (
            <button
              key={sq}
              type="button"
              onClick={() => {
                setQuery(sq);
                void handleSearch(sq);
              }}
              className="px-2 py-1 rounded border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-[11px] font-mono text-slate-300 cursor-pointer"
              dir="ltr"
            >
              {sq}
            </button>
          ))}
        </div>

        {searchResult && (
          <div className="space-y-3 pt-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
              <span>
                النتائج المطابقة لـ <strong className="text-white">{searchResult.query}</strong>: {searchResult.totalHits}
              </span>
              <span className="font-mono text-slate-500" dir="ltr">
                {searchResult.checkedAt.slice(0, 19).replace("T", " ")} UTC
              </span>
            </div>

            <div className="rounded-lg border border-cyan-500/25 bg-[#070b11] px-3 py-2 text-[11px] text-cyan-200/90">
              {searchResult.antiHallucinationNote}
            </div>

            {searchResult.hits.length === 0 ? (
              <div className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-6 text-center text-xs text-slate-400">
                لا توجد مستندات مطابقة داخل الفهرس المحلي — لم يتم اختلاق إجابة غير موثقة.
              </div>
            ) : (
              <div className="space-y-2.5">
                {searchResult.hits.map((hit) => (
                  <article
                    key={hit.doc.id}
                    className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <h3 className="text-xs font-bold text-white">{hit.doc.title}</h3>
                        <div className="font-mono text-[10px] text-cyan-400 mt-0.5" dir="ltr">
                          source: {hit.doc.source} · updated: {hit.doc.updatedAt.slice(0, 10)}
                        </div>
                      </div>
                      <span className="font-mono text-[10px] text-emerald-400 tabular-nums shrink-0" dir="ltr">
                        score: {hit.score.toFixed(2)}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                      {hit.snippet}
                    </p>
                    <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-slate-500" dir="ltr">
                      <span>[{hit.doc.category}]</span>
                      <span>[{hit.doc.status}]</span>
                      <span>matched: {hit.matchedTerms.join(", ")}</span>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Browsable Index */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1f2b3c] pb-3">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-red-500" />
            <h2 className="text-sm font-bold text-white">
              فهرس المستندات المخزنة ({filteredDocs.length})
            </h2>
          </div>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            aria-label="تصفية حسب التصنيف"
            className="rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            {categories.map((cat) => (
              <option key={cat} value={cat} className="bg-[#0d131d]">
                {cat === "all" ? "كل التصنيفات" : cat}
              </option>
            ))}
          </select>
        </div>

        {loadingIndex ? (
          <div className="py-8 text-center text-xs text-slate-400">جاري تحميل الفهرس...</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-[520px] overflow-y-auto pl-1">
            {filteredDocs.map((doc) => (
              <div
                key={doc.id}
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-3.5 space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2 min-w-0">
                    <BookMarked className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <div className="text-xs font-bold text-white truncate">{doc.title}</div>
                      <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                        {doc.id} · {doc.source}
                      </div>
                    </div>
                  </div>
                  <span className="font-mono text-[10px] text-emerald-400 shrink-0" dir="ltr">
                    {doc.status}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed line-clamp-3">
                  {doc.content}
                </p>
                <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                  {doc.category} · {doc.tags.slice(0, 4).join(" · ")}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
