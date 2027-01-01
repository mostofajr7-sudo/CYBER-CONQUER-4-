import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Loader2,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { SAMPLE_CODE_PYTHON } from "../data/conquerKnowledge";
import {
  SUPPORTED_CODE_LANGUAGES,
  type AuditLogEntry,
  type CodeLanguage,
  type CodeReviewRecord,
} from "../types/conquer";
import { redactSecrets } from "../utils/securityGuards";

interface CodeReviewViewProps {
  reviews: CodeReviewRecord[];
  onAddReview: (record: CodeReviewRecord) => void;
  onDeleteReview: (id: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

export function CodeReviewView({
  reviews,
  onAddReview,
  onDeleteReview,
  onLogAudit,
}: CodeReviewViewProps) {
  const [title, setTitle] = useState("مراجعة استعلام SQL وإعدادات التطوير");
  const [language, setLanguage] = useState<CodeLanguage>("Python");
  const [code, setCode] = useState(SAMPLE_CODE_PYTHON);
  const [activeId, setActiveId] = useState<string>(reviews[0]?.id ?? "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedPatchIdx, setCopiedPatchIdx] = useState<number | null>(null);

  const activeReview = reviews.find((r) => r.id === activeId) ?? reviews[0] ?? null;

  const highlightedLines = useMemo(() => {
    const map = new Map<number, string>();
    activeReview?.findings.forEach((f) => {
      map.set(f.line, f.severity);
    });
    return map;
  }, [activeReview]);

  const handleAnalyze = async () => {
    if (!code.trim() || loading) return;
    setLoading(true);
    setError(null);

    const { redacted, count } = redactSecrets(code);
    try {
      const res = await fetch("/api/conquer/code-review", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title,
          language,
          code: redacted,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        summary?: string;
        findings?: CodeReviewRecord["findings"];
        modelUsed?: string;
        analysisMode?: "gemini_api" | "deterministic_fallback";
      };
      if (!res.ok) throw new Error(data.error ?? "تعذر تنفيذ مراجعة الكود.");

      const record: CodeReviewRecord = {
        id: `cr-${Date.now()}`,
        title: title.trim() || `مراجعة ${language}`,
        language,
        code: redacted,
        summary: data.summary ?? "",
        findings: Array.isArray(data.findings) ? data.findings : [],
        redactedCount: count,
        modelUsed: data.modelUsed ?? "static-rule-engine",
        analysisMode: data.analysisMode ?? "deterministic_fallback",
        createdAt: new Date().toISOString(),
      };
      onAddReview(record);
      setActiveId(record.id);
      onLogAudit({
        actor: "worker",
        action: "code_review",
        decision: record.findings.length > 0 ? "warn" : "info",
        target: `${record.language} (${record.findings.length} findings)`,
        detail: `إخفاء ${count} قيمة سرية قبل الإرسال · ${record.title}`,
        source: "CodeIntelligence",
      });
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "خطأ في الاتصال بمحرك الكود."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Input Form */}
        <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Code2 className="w-4 h-4 text-red-500" />
            <h2 className="text-sm font-semibold text-white">
              مراجعة الكود الأمنية (13 لغة)
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="عنوان المراجعة"
              className="sm:col-span-2 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
            />
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value as CodeLanguage)}
              className="rounded-lg border border-[#232834] bg-[#050608] px-2.5 py-2 text-xs font-mono text-white focus:outline-none focus:border-red-500/60"
              dir="ltr"
            >
              {SUPPORTED_CODE_LANGUAGES.map((lang) => (
                <option key={lang} value={lang}>
                  {lang}
                </option>
              ))}
            </select>
          </div>

          <textarea
            dir="ltr"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            rows={14}
            className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 font-mono text-[11px] text-slate-200 leading-relaxed focus:outline-none focus:border-red-500/60"
            placeholder="Paste source code for defensive review..."
          />

          <div className="flex items-center gap-2 text-[11px] text-slate-400">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>
              يتم إخفاء كلمات المرور ومفاتيح API تلقائياً (Secret Redaction) قبل
              إرسال الكود للتحليل.
            </span>
          </div>

          {error && (
            <div className="text-xs text-red-400 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="button"
            onClick={handleAnalyze}
            disabled={loading}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer"
          >
            {loading ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            <span>
              {loading ? "جاري فحص الأسطر..." : "بدء المراجعة الأمنية وربط الأسطر"}
            </span>
          </button>

          {reviews.length > 0 && (
            <div className="pt-3 border-t border-[#232834] space-y-2">
              <div className="text-[11px] text-slate-400">
                المراجعات المحفوظة ({reviews.length})
              </div>
              {reviews.map((r) => (
                <div
                  key={r.id}
                  className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-xs ${
                    activeReview?.id === r.id
                      ? "bg-red-950/20 border-red-500/40 text-white"
                      : "bg-[#050608] border-[#232834] text-slate-300"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setActiveId(r.id)}
                    className="flex-1 text-right truncate cursor-pointer"
                  >
                    <span className="font-mono text-red-400 ml-1.5" dir="ltr">
                      {r.language}
                    </span>
                    {r.title}
                  </button>
                  <button
                    type="button"
                    onClick={() => onDeleteReview(r.id)}
                    className="text-slate-500 hover:text-red-400 cursor-pointer"
                    aria-label="حذف"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Line-linked Findings Output */}
        <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
          {!activeReview ? (
            <div className="py-20 text-center text-xs text-slate-500">
              اختر لغة البرمجة واضغط «بدء المراجعة الأمنية» لعرض الكود المرقم
              والملاحظات المرتبطة بكل سطر.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#232834] pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    {activeReview.title}
                  </h3>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5" dir="ltr">
                    {activeReview.language} · {activeReview.findings.length} findings ·{" "}
                    {activeReview.redactedCount} secret(s) redacted
                  </div>
                </div>
                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2" dir="ltr">
                  <span className={activeReview.analysisMode === "gemini_api" ? "text-emerald-400" : "text-amber-400"}>
                    {activeReview.analysisMode === "gemini_api" ? "LIVE GEMINI" : "DETERMINISTIC SAST"}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{activeReview.modelUsed}</span>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">
                {activeReview.summary}
              </p>

              {/* Numbered Code Viewer */}
              <div
                dir="ltr"
                className="rounded-lg border border-[#232834] bg-[#050608] overflow-x-auto max-h-72 overflow-y-auto font-mono text-[11px]"
              >
                {activeReview.code.split(/\r?\n/).map((line, i) => {
                  const num = i + 1;
                  const sev = highlightedLines.get(num);
                  return (
                    <div
                      key={`${activeReview.id}-ln-${num}`}
                      className={`flex gap-3 px-3 py-0.5 ${
                        sev === "critical" || sev === "high"
                          ? "bg-red-950/40"
                          : sev === "medium"
                          ? "bg-amber-950/30"
                          : ""
                      }`}
                    >
                      <span className="w-7 text-right text-slate-600 select-none shrink-0 tabular-nums">
                        {num}
                      </span>
                      <span className="text-slate-200 whitespace-pre">
                        {line || " "}
                      </span>
                    </div>
                  );
                })}
              </div>

              {/* Findings List */}
              <div className="space-y-3">
                {activeReview.findings.map((f, idx) => (
                  <div
                    key={`${activeReview.id}-f-${idx}`}
                    className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-white">
                        سطر{" "}
                        <span className="font-mono text-red-400">
                          {f.line}
                        </span>{" "}
                        · {f.issue}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400" dir="ltr">
                        <span
                          className={
                            f.severity === "critical" || f.severity === "high"
                              ? "text-red-400"
                              : f.severity === "medium"
                              ? "text-amber-400"
                              : "text-emerald-400"
                          }
                        >
                          {f.severity.toUpperCase()}
                        </span>{" "}
                        · {f.confidence} · {f.cweId || "N/A"} · {f.mitreId || "N/A"}
                      </span>
                    </div>
                    <div className="text-xs text-slate-400 leading-relaxed">
                      الأثر: {f.impact}
                    </div>
                    <div className="text-xs text-emerald-300/90 leading-relaxed">
                      المعالجة: {f.remediation}
                    </div>
                    {f.suggestedPatch && (
                      <div className="rounded border border-emerald-500/25 bg-[#070b11] p-2.5 space-y-1.5">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-emerald-300 font-semibold">التصحيح المقترح</span>
                          <button
                            type="button"
                            onClick={() => {
                              navigator.clipboard.writeText(f.suggestedPatch ?? "");
                              setCopiedPatchIdx(idx);
                              setTimeout(() => setCopiedPatchIdx(null), 1600);
                            }}
                            className="inline-flex items-center gap-1 text-slate-300 hover:text-white cursor-pointer"
                          >
                            {copiedPatchIdx === idx ? (
                              <Check className="w-3 h-3 text-emerald-400" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                            <span>{copiedPatchIdx === idx ? "تم النسخ" : "نسخ التصحيح"}</span>
                          </button>
                        </div>
                        <pre
                          dir="ltr"
                          className="font-mono text-[11px] text-emerald-200 overflow-x-auto whitespace-pre-wrap"
                        >
                          {f.suggestedPatch}
                        </pre>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
