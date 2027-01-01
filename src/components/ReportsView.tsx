import { useState } from "react";
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileText,
  Loader2,
  MessageSquare,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  ASSET_TYPE_LABELS,
  SEVERITY_LABELS,
  STATUS_LABELS,
  type AssessmentReport,
  type AssetNode,
  type ExplorationNode,
  type HttpEvidence,
  type ScopePolicy,
} from "../types/artex";
import type {
  CodeReviewRecord,
  CustodyItem,
  NmapHostRecord,
  ThreatAnalysisRecord,
} from "../types/conquer";
import { MarkdownViewer } from "./MarkdownViewer";

type ReportLang = "ar" | "en" | "both";

interface ReportsViewProps {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  nmapHosts?: NmapHostRecord[];
  codeReviews?: CodeReviewRecord[];
  threats?: ThreatAnalysisRecord[];
  custodyItems?: CustodyItem[];
  reports: AssessmentReport[];
  onAddReport: (report: AssessmentReport) => void;
  onDeleteReport: (id: string) => void;
  onExportJson: () => void;
  onSendReportToChat?: (markdown: string, title: string) => void;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildLocalMarkdownDraft(
  policy: ScopePolicy,
  assets: AssetNode[],
  explorations: ExplorationNode[],
  evidences: HttpEvidence[],
  nmapHosts: NmapHostRecord[],
  codeReviews: CodeReviewRecord[],
  threats: ThreatAnalysisRecord[],
  custodyItems: CustodyItem[],
  lang: ReportLang
): string {
  const dateStr = new Date().toISOString().slice(0, 10);
  const assetRows = assets
    .map(
      (a) =>
        `| \`${a.value}\` | ${ASSET_TYPE_LABELS[a.type]} | ${
          a.inScope ? "In Scope" : "Blocked"
        } | ${a.metadata || "—"} |`
    )
    .join("\n");

  const nmapLines = nmapHosts
    .map(
      (h) =>
        `- **${h.ip}** (${h.hostname || "host"}) · ${h.ports.length} ports · Risk: ${h.highestRisk}`
    )
    .join("\n");

  const codeLines = codeReviews
    .map(
      (c) =>
        `- **${c.title}** (\`${c.language}\`) · ${c.findings.length} findings · ${c.redactedCount} redacted`
    )
    .join("\n");

  const threatLines = threats
    .map(
      (t) =>
        `- **${t.title}** · ${t.classification} · ${t.severity.toUpperCase()} (${t.confidence}) · ${t.iocs.length} IOCs`
    )
    .join("\n");

  const custodyLines = custodyItems
    .map(
      (ci) =>
        `- \`${ci.evidenceName}\` · SHA-256: \`${ci.sha256}\` · ${ci.integrityStatus}`
    )
    .join("\n");

  const evBlocks = evidences
    .map(
      (ev) => `### ${ev.title} (${SEVERITY_LABELS[ev.severity]})
${ev.analysisSummary}

**Remediation:**
${ev.remediation.map((r) => `- ${r}`).join("\n")}`
    )
    .join("\n\n");

  if (lang === "en") {
    return `# CYBER CONQUER 4 Security Assessment Report — ${policy.engagementName}

- **Date:** ${dateStr}
- **Assets:** ${assets.length} (${assets.filter((a) => a.inScope).length} in scope)
- **Nmap Hosts:** ${nmapHosts.length}
- **Code Reviews:** ${codeReviews.length}
- **Threat Records:** ${threats.length}
- **Custody Items:** ${custodyItems.length}

## 1. Executive Summary
${policy.objective}

## 2. Scope
- Allowed: ${policy.allowedTargets.map((t) => `\`${t}\``).join(" · ")}
- Denied: ${policy.deniedTargets.map((t) => `\`${t}\``).join(" · ")}

## 3. Assets
| Asset | Type | Scope | Notes |
| --- | --- | --- | --- |
${assetRows || "| — | — | — | None |"}

## 4. Findings & Evidence
${evBlocks || "No HTTP evidence recorded yet."}

### Nmap Hosts
${nmapLines || "No Nmap scans parsed."}

### Code Reviews
${codeLines || "No code reviews recorded."}

### Threat Intelligence
${threatLines || "No threat records."}

## 5. Chain of Custody (SHA-256)
${custodyLines || "No custody items registered."}

## 6. Limitations & Confidence
Automated parsing and AI-assisted summaries require independent human verification before remediation sign-off.
`;
  }

  return `# ${lang === "both" ? "تقرير CYBER CONQUER 4 الأمني / Security Assessment Report" : "تقرير CYBER CONQUER 4 الأمني"} — ${policy.engagementName}

- **التاريخ / Date:** ${dateStr}
- **الأصول:** ${assets.length} (${assets.filter((a) => a.inScope).length} داخل النطاق)
- **مضيفات Nmap:** ${nmapHosts.length} · **مراجعات الكود:** ${codeReviews.length} · **التهديدات:** ${threats.length} · **سلسلة الحيازة:** ${custodyItems.length}

## 1. ${lang === "both" ? "Executive Summary / " : ""}الملخص التنفيذي
${policy.objective}

## 2. ${lang === "both" ? "Scope / " : ""}نطاق التقييم والضوابط
- **النطاق المسموح:** ${policy.allowedTargets.map((t) => `\`${t}\``).join(" · ")}
- **قائمة المنع:** ${policy.deniedTargets.map((t) => `\`${t}\``).join(" · ")}

## 3. ${lang === "both" ? "Assets / " : ""}خريطة الأصول
| الأصل | النوع | النطاق | ملاحظات |
| --- | --- | --- | --- |
${assetRows || "| — | — | — | لا توجد أصول |"}

## 4. ${lang === "both" ? "Explorations / " : ""}مسار الاستكشاف وبوابات الموافقة
${explorations.map((e) => `- **${e.title}** — ${STATUS_LABELS[e.status]} · ${e.guardrailReason}`).join("\n") || "لا توجد مهام مسجلة."}

## 5. ${lang === "both" ? "Findings & Evidence / " : ""}الأدلة والملاحظات الدفاعية
${evBlocks || "لا توجد أدلة HTTP مسجلة بعد."}

### Nmap
${nmapLines || "لم يتم تحليل مخرجات Nmap بعد."}

### Code Intelligence
${codeLines || "لا توجد مراجعات كود محفوظة."}

### Threat Intelligence
${threatLines || "لا توجد تحليلات تهديد محفوظة."}

## 6. ${lang === "both" ? "Chain of Custody / " : ""}سلسلة الحيازة (SHA-256)
${custodyLines || "لا توجد أدلة مسجلة في الحيازة."}

## 7. ${lang === "both" ? "Limitations & Confidence / " : ""}الحدود ومستوى الثقة
النتائج المولّدة آلياً تُميَّز بين المؤكد بدليل والمحتمل؛ ولا يُعتبر وجود منفذ وحده إثباتاً لثغرة دون تحقق مستقل.
`;
}

function triggerDownload(filename: string, content: string, mime: string) {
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

export function ReportsView({
  policy,
  assets,
  explorations,
  evidences,
  nmapHosts = [],
  codeReviews = [],
  threats = [],
  custodyItems = [],
  reports,
  onAddReport,
  onDeleteReport,
  onExportJson,
  onSendReportToChat,
}: ReportsViewProps) {
  const [selectedId, setSelectedId] = useState<string>(reports[0]?.id ?? "");
  const [lang, setLang] = useState<ReportLang>("both");
  const [viewMode, setViewMode] = useState<"preview" | "raw">("preview");
  const [draft, setDraft] = useState<string>(
    () =>
      reports[0]?.markdown ??
      buildLocalMarkdownDraft(
        policy,
        assets,
        explorations,
        evidences,
        nmapHosts,
        codeReviews,
        threats,
        custodyItems,
        "both"
      )
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const activeReport = reports.find((r) => r.id === selectedId) ?? null;

  const handleGenerateAiReport = async () => {
    if (loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/artex/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          policy,
          assets,
          explorations,
          evidences,
          nmapHosts,
          codeReviews,
          threats,
          custodyItems,
          language: lang,
        }),
      });
      const data = (await res.json()) as { error?: string; markdown?: string };
      if (!res.ok) throw new Error(data.error ?? "تعذر توليد التقرير.");
      const markdown = data.markdown?.trim() ?? "";
      if (!markdown) throw new Error("أرجع الخادم تقريراً فارغاً.");

      const newReport: AssessmentReport = {
        id: `rep-${Date.now()}`,
        title: `تقرير ${policy.engagementName} (${lang.toUpperCase()})`,
        markdown,
        createdAt: new Date().toISOString(),
        statsSnapshot: {
          assets: assets.length,
          inScopeAssets: assets.filter((a) => a.inScope).length,
          approvedIntents: explorations.filter(
            (e) => e.status === "approved" || e.status === "completed"
          ).length,
          blockedIntents: explorations.filter((e) => e.status === "blocked")
            .length,
          evidences: evidences.length,
        },
      };
      onAddReport(newReport);
      setSelectedId(newReport.id);
      setDraft(markdown);
      setViewMode("preview");
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "حدث خطأ أثناء توليد التقرير."
      );
    } finally {
      setLoading(false);
    }
  };

  const handleRefreshLocalDraft = () => {
    setDraft(
      buildLocalMarkdownDraft(
        policy,
        assets,
        explorations,
        evidences,
        nmapHosts,
        codeReviews,
        threats,
        custodyItems,
        lang
      )
    );
    setSelectedId("");
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(draft);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  const dateTag = new Date().toISOString().slice(0, 10);

  const handleDownloadHtml = () => {
    const html = `<!doctype html><html lang="${lang === "en" ? "en" : "ar"}" dir="${lang === "en" ? "ltr" : "rtl"}"><head><meta charset="utf-8"><title>CYBER CONQUER 4 Report</title><style>body{background:#050608;color:#e2e8f0;font-family:system-ui,sans-serif;max-width:920px;margin:40px auto;padding:0 24px;line-height:1.7}pre{background:#0c0e13;border:1px solid #232834;padding:20px;border-radius:10px;white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:13px}</style></head><body><h1>CYBER CONQUER 4 — Security Assessment Report</h1><pre>${escapeHtml(draft)}</pre></body></html>`;
    triggerDownload(
      `conquer4-report-${dateTag}.html`,
      html,
      "text/html;charset=utf-8"
    );
  };

  const handleDownloadCsv = () => {
    const esc = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
    const rows = [
      "source,item,scope_or_severity,detail",
      ...assets.map((a) =>
        ["asset", a.value, a.inScope ? "in_scope" : "blocked", a.metadata]
          .map(esc)
          .join(",")
      ),
      ...evidences.map((e) =>
        ["http_evidence", e.title, e.severity, e.analysisSummary]
          .map(esc)
          .join(",")
      ),
      ...nmapHosts.map((h) =>
        ["nmap_host", h.ip, h.highestRisk, `${h.ports.length} ports`]
          .map(esc)
          .join(",")
      ),
      ...custodyItems.map((c) =>
        ["custody", c.evidenceName, c.integrityStatus, c.sha256]
          .map(esc)
          .join(",")
      ),
    ];
    triggerDownload(
      `conquer4-summary-${dateTag}.csv`,
      rows.join("\n"),
      "text/csv;charset=utf-8"
    );
  };

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-white">
            التقارير الأمنية ثنائية اللغة (14 قسماً)
          </h2>
          <p className="text-xs text-slate-400">
            يجمع الأصول وNmap وبوابات الموافقة وأدلة HTTP ومراجعات الكود
            والتهديدات وسلسلة الحيازة SHA-256.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-[#050608] border border-[#232834]">
            {(
              [
                { id: "ar", label: "AR" },
                { id: "en", label: "EN" },
                { id: "both", label: "AR+EN" },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLang(opt.id)}
                className={`px-2.5 py-1 rounded text-[11px] font-mono cursor-pointer ${
                  lang === opt.id
                    ? "bg-red-600/20 text-red-300"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleRefreshLocalDraft}
            className="px-3 py-2 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-200 text-xs cursor-pointer whitespace-nowrap"
          >
            مسودة فورية
          </button>

          <button
            type="button"
            onClick={handleGenerateAiReport}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer whitespace-nowrap"
          >
            {loading ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            <span>
              {loading ? "جاري التوليد..." : "توليد تقرير 14 قسماً"}
            </span>
          </button>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-lg border border-red-500/40 bg-red-950/30 text-red-200 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <aside className="xl:col-span-3 rounded-xl border border-[#232834] bg-[#0C0E13] p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-[#232834] pb-2.5">
            <h3 className="text-xs font-semibold text-white">
              التقارير المحفوظة
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {reports.length}
            </span>
          </div>

          {reports.length === 0 ? (
            <p className="text-xs text-slate-500 py-6 text-center leading-relaxed">
              تظهر هنا التقارير المولدة. يتم عرض المسودة الفورية حالياً.
            </p>
          ) : (
            <div className="space-y-2">
              {reports.map((rep) => (
                <div
                  key={rep.id}
                  className={`p-3 rounded-lg border ${
                    activeReport?.id === rep.id
                      ? "bg-red-950/20 border-red-500/50"
                      : "bg-[#050608] border-[#232834]"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedId(rep.id);
                      setDraft(rep.markdown);
                    }}
                    className="w-full text-right cursor-pointer"
                  >
                    <div className="text-xs font-medium text-white line-clamp-2">
                      {rep.title}
                    </div>
                    <div className="text-[10px] text-slate-400 font-mono tabular-nums mt-1">
                      {rep.statsSnapshot.assets} أصل ·{" "}
                      {rep.statsSnapshot.evidences} دليل
                    </div>
                  </button>
                  <div className="flex justify-end mt-2">
                    <button
                      type="button"
                      onClick={() => onDeleteReport(rep.id)}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                      aria-label="حذف التقرير"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </aside>

        <section className="xl:col-span-9 rounded-xl border border-[#232834] bg-[#0C0E13] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-[#232834] bg-[#0A0C10]">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-[#050608] border border-[#232834]">
              <button
                type="button"
                onClick={() => setViewMode("preview")}
                className={`px-3 py-1 rounded text-xs cursor-pointer ${
                  viewMode === "preview"
                    ? "bg-red-600/20 text-red-200"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                معاينة
              </button>
              <button
                type="button"
                onClick={() => setViewMode("raw")}
                className={`px-3 py-1 rounded text-xs cursor-pointer ${
                  viewMode === "raw"
                    ? "bg-red-600/20 text-red-200"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                Markdown
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              {onSendReportToChat && (
                <button
                  type="button"
                  onClick={() =>
                    onSendReportToChat(
                      draft,
                      activeReport?.title ?? policy.engagementName
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-red-500/40 bg-red-950/30 hover:bg-red-950/60 text-red-200 cursor-pointer whitespace-nowrap"
                >
                  <MessageSquare className="w-3.5 h-3.5" />
                  <span>مناقشة في الشات</span>
                </button>
              )}
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[#232834] hover:border-red-500/40 text-slate-200 cursor-pointer"
              >
                {copied ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copied ? "تم" : "نسخ"}</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerDownload(
                    `conquer4-report-${dateTag}.md`,
                    draft,
                    "text/markdown;charset=utf-8"
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-red-500/40 bg-red-600/15 text-red-200 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>MD</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadHtml}
                className="px-2.5 py-1.5 rounded-lg border border-[#232834] text-slate-200 hover:border-red-500/40 cursor-pointer"
              >
                HTML
              </button>
              <button
                type="button"
                onClick={handleDownloadCsv}
                className="px-2.5 py-1.5 rounded-lg border border-[#232834] text-slate-200 hover:border-red-500/40 cursor-pointer"
              >
                CSV
              </button>
              <button
                type="button"
                onClick={onExportJson}
                className="px-2.5 py-1.5 rounded-lg border border-[#232834] text-slate-200 hover:border-red-500/40 cursor-pointer"
              >
                JSON
              </button>
            </div>
          </div>

          {viewMode === "preview" ? (
            <div className="p-6 sm:p-8 max-h-[640px] overflow-y-auto">
              <div className="flex items-center gap-2 text-xs text-slate-500 mb-4">
                <FileText className="w-3.5 h-3.5" />
                <span>معاينة التقرير</span>
              </div>
              <MarkdownViewer markdown={draft} />
            </div>
          ) : (
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              rows={24}
              className="w-full p-5 bg-[#050608] text-slate-200 font-mono text-[12px] leading-relaxed focus:outline-none resize-y"
            />
          )}
        </section>
      </div>
    </div>
  );
}
