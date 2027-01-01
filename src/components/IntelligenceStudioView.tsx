import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  FileText,
  GitCompareArrows,
  Loader2,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
} from "lucide-react";
import type { AssetNode, ExplorationNode, HttpEvidence, ScopePolicy } from "../types/artex";
import type { CodeReviewRecord, NmapHostRecord } from "../types/conquer";
import type { PentestFinding } from "../types/pentest";
import {
  buildAssetTimeline,
  buildBugBountySubmissionTemplate,
  buildUnifiedExecutiveReport,
  computeRiskScore,
  computeSnapshotDiff,
  type BugBountyFormat,
  type ScanSnapshotRecord,
  type TimelineEventKind,
} from "../utils/assetIntelligence";
import {
  exportGuardrailPolicyJson,
  generateGoArtexBridgeSpecJson,
  generatePostgresSchemaSql,
} from "../utils/guardrailBrakes";

interface IntelligenceStudioViewProps {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  pentestFindings: PentestFinding[];
  codeReviews: CodeReviewRecord[];
  nmapHosts: NmapHostRecord[];
}

interface ExplainResponse {
  mode: "gemini_api" | "deterministic_fallback";
  modelUsed: string;
  notice: string;
  rootCause: string;
  impact: string;
  remediationSteps: string[];
  verificationChecklist: string[];
  references: string[];
}

const SNAPSHOT_KEY = "conquer4_studio_snapshots_v1";

const KIND_LABELS: Record<TimelineEventKind, string> = {
  asset: "أصل",
  exploration: "نية استكشاف",
  http_evidence: "دليل HTTP/HAR",
  pentest_finding: "ملاحظة فحص",
  code_review: "مراجعة كود",
  nmap_host: "مضيف Nmap",
};

function loadInitialSnapshots(): ScanSnapshotRecord[] {
  try {
    const raw = localStorage.getItem(SNAPSHOT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as ScanSnapshotRecord[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function IntelligenceStudioView({
  policy,
  assets,
  explorations,
  evidences,
  pentestFindings,
  codeReviews,
  nmapHosts,
}: IntelligenceStudioViewProps) {
  const [subTab, setSubTab] = useState<"timeline" | "explainer" | "diff" | "bounty">("timeline");
  const [selectedAssetId, setSelectedAssetId] = useState<string>(assets[0]?.id ?? "");
  const [timelineSearch, setTimelineSearch] = useState("");
  const [timelineKind, setTimelineKind] = useState<"all" | TimelineEventKind>("all");

  // AI Explainer state
  const [selectedFindingId, setSelectedFindingId] = useState<string>(pentestFindings[0]?.id ?? "");
  const [customTitle, setCustomTitle] = useState("Missing Content-Security-Policy Header");
  const [customCwe, setCustomCwe] = useState("CWE-693");
  const [customTarget, setCustomTarget] = useState("https://portal.lab.internal");
  const [customSeverity, setCustomSeverity] = useState("medium");
  const [explaining, setExplaining] = useState(false);
  const [explainResult, setExplainResult] = useState<ExplainResponse | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);

  // Snapshots & Time-Series Diff
  const [snapshots, setSnapshots] = useState<ScanSnapshotRecord[]>(() => loadInitialSnapshots());
  const [snapshotLabel, setSnapshotLabel] = useState("");
  const [baseSnapId, setBaseSnapId] = useState<string>("");
  const [currSnapId, setCurrSnapId] = useState<string>("");

  // Bug Bounty Studio
  const [bbFormat, setBbFormat] = useState<BugBountyFormat>("hackerone");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Live Hybrid Readiness Probe (Cloud / Ollama / ARTEX / Local Kali)
  const [readiness, setReadiness] = useState<{
    loading: boolean;
    environment?: string;
    ollamaOk?: boolean;
    ollamaDetail?: string;
    artexOk?: boolean;
    artexDetail?: string;
    toolsInstalled?: number;
    toolsTotal?: number;
  }>({ loading: false });

  const refreshReadiness = async () => {
    setReadiness((prev) => ({ ...prev, loading: true }));
    try {
      const res = await fetch("/api/conquer/bootstrap/status");
      const json = (await res.json()) as {
        environment?: string;
        ollama?: { connected?: boolean; detail?: string };
        artex?: { connected?: boolean; detail?: string };
        tools?: Array<{ installed?: boolean }>;
      };
      const total = Array.isArray(json.tools) ? json.tools.length : 0;
      const installed = Array.isArray(json.tools)
        ? json.tools.filter((t) => t.installed).length
        : 0;
      setReadiness({
        loading: false,
        environment: json.environment,
        ollamaOk: Boolean(json.ollama?.connected),
        ollamaDetail: json.ollama?.detail,
        artexOk: Boolean(json.artex?.connected),
        artexDetail: json.artex?.detail,
        toolsInstalled: installed,
        toolsTotal: total,
      });
    } catch {
      setReadiness((prev) => ({ ...prev, loading: false }));
    }
  };

  useEffect(() => {
    void refreshReadiness();
  }, []);

  const activeAsset = assets.find((a) => a.id === selectedAssetId) ?? assets[0] ?? null;

  const timelineEvents = useMemo(() => {
    if (!activeAsset) return [];
    return buildAssetTimeline({
      asset: activeAsset,
      explorations,
      evidences,
      pentestFindings,
      codeReviews,
      nmapHosts,
    });
  }, [activeAsset, explorations, evidences, pentestFindings, codeReviews, nmapHosts]);

  const filteredTimeline = useMemo(() => {
    const q = timelineSearch.trim().toLowerCase();
    return timelineEvents.filter((ev) => {
      if (timelineKind !== "all" && ev.kind !== timelineKind) return false;
      if (!q) return true;
      return (
        ev.title.toLowerCase().includes(q) ||
        ev.detail.toLowerCase().includes(q) ||
        (ev.ref ?? "").toLowerCase().includes(q)
      );
    });
  }, [timelineEvents, timelineKind, timelineSearch]);

  const selectedFindingObj = useMemo(() => {
    const found = pentestFindings.find((f) => f.id === selectedFindingId);
    if (found) return found;
    return {
      id: "custom-finding",
      title: customTitle,
      target: customTarget,
      severity: customSeverity,
      cwe: customCwe,
      cve: undefined as string | undefined,
      adapterId: "manual",
      summary: `ملاحظة أمنية تحتاج تحليلاً دفاعياً على ${customTarget}.`,
      evidenceSnippet: "",
      remediation:
        explainResult?.remediationSteps.join(" — ") ||
        "طبّق الضوابط الدفاعية الموصى بها وأعد التحقق بشرياً داخل النطاق المصرّح به.",
      fingerprintSha256: undefined as string | undefined,
    };
  }, [pentestFindings, selectedFindingId, customTitle, customTarget, customSeverity, customCwe, explainResult]);

  const handleExplainFinding = async () => {
    setExplaining(true);
    setExplainError(null);
    try {
      const res = await fetch("/api/conquer/findings/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: selectedFindingObj.title,
          target: selectedFindingObj.target,
          severity: selectedFindingObj.severity,
          cwe: selectedFindingObj.cwe,
          cve: selectedFindingObj.cve,
          adapterId: selectedFindingObj.adapterId,
          summary: selectedFindingObj.summary,
          evidenceSnippet: selectedFindingObj.evidenceSnippet,
        }),
      });
      const json = (await res.json()) as ExplainResponse & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذر توليد الشرح.");
      setExplainResult(json);
    } catch (err: unknown) {
      setExplainError(err instanceof Error ? err.message : "خطأ أثناء الاتصال بالخادم.");
    } finally {
      setExplaining(false);
    }
  };

  const persistSnapshots = (next: ScanSnapshotRecord[]) => {
    setSnapshots(next);
    try {
      localStorage.setItem(SNAPSHOT_KEY, JSON.stringify(next.slice(0, 20)));
    } catch {
      // ignore storage quota
    }
  };

  const handleSaveSnapshot = () => {
    const label = snapshotLabel.trim() || `Snapshot #${snapshots.length + 1}`;
    const snap: ScanSnapshotRecord = {
      id: `snap-${Date.now()}`,
      label,
      createdAt: new Date().toISOString(),
      riskScore: computeRiskScore(pentestFindings),
      findings: pentestFindings,
    };
    const next = [snap, ...snapshots].slice(0, 20);
    persistSnapshots(next);
    setSnapshotLabel("");
    if (next.length === 1) setBaseSnapId(snap.id);
    if (next.length >= 2) {
      setCurrSnapId(next[0].id);
      setBaseSnapId(next[1].id);
    }
  };

  const activeDiff = useMemo(() => {
    const base = snapshots.find((s) => s.id === baseSnapId) ?? snapshots[1];
    const curr = snapshots.find((s) => s.id === currSnapId) ?? snapshots[0];
    if (!base || !curr || base.id === curr.id) return null;
    return computeSnapshotDiff(base, curr);
  }, [snapshots, baseSnapId, currSnapId]);

  const bountyPreview = useMemo(
    () =>
      buildBugBountySubmissionTemplate(bbFormat, {
        title: selectedFindingObj.title,
        target: selectedFindingObj.target,
        severity: selectedFindingObj.severity,
        cwe: selectedFindingObj.cwe,
        cve: selectedFindingObj.cve,
        adapterId: selectedFindingObj.adapterId,
        summary: explainResult?.rootCause ?? selectedFindingObj.summary,
        evidenceSnippet: selectedFindingObj.evidenceSnippet,
        remediation:
          explainResult?.remediationSteps.join("\n- ") || selectedFindingObj.remediation,
        fingerprintSha256: selectedFindingObj.fingerprintSha256,
      }),
    [bbFormat, selectedFindingObj, explainResult]
  );

  const executiveReport = useMemo(
    () =>
      buildUnifiedExecutiveReport({
        engagementName: policy.engagementName || "CYBER CONQUER 4 Assessment",
        assets,
        pentestFindings,
        codeReviews,
        nmapHosts,
        latestDiff: activeDiff,
      }),
    [policy.engagementName, assets, pentestFindings, codeReviews, nmapHosts, activeDiff]
  );

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const downloadFile = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Studio Header */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-[11px] text-cyan-400 font-mono tracking-wider" dir="ltr">
            INTELLIGENCE STUDIO · TIMELINE · DIFF · BUG BOUNTY REPORTS
          </div>
          <h1 className="text-xl font-bold text-white">
            استوديو الذكاء الأمني وتقارير Bug Bounty
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            يجمع الخط الزمني الكامل لكل أصل، ومساعد شرح الثغرات والإصلاح المدعوم بالذكاء الاصطناعي، والمقارنة الزمنية للّقطات، وقوالب تقارير جاهزة للإرسال لـ HackerOne وBugcrowd وIntigriti مع حزمة التصدير الذاتي لـ Kali وPostgreSQL.
          </p>
        </div>
        <div className="text-xs text-slate-400 font-mono tabular-nums shrink-0" dir="ltr">
          {assets.length} assets · {pentestFindings.length} findings · {snapshots.length} snapshots
        </div>
      </section>

      {/* Live Hybrid Readiness Strip */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-slate-300">
          <span className="inline-flex items-center gap-1.5 font-semibold text-white">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            جاهزية التشغيل الهجينة:
          </span>
          <span className="font-mono text-[11px] text-slate-400" dir="ltr">
            Env:{" "}
            <strong className="text-slate-200">
              {readiness.environment === "kali_or_linux_local" ? "Kali / Local Linux" : "Cloud Sandbox"}
            </strong>
            {" · "}Ollama:{" "}
            <strong className={readiness.ollamaOk ? "text-emerald-400" : "text-amber-400"}>
              {readiness.ollamaOk ? "ONLINE (11434)" : "OFFLINE"}
            </strong>
            {" · "}ARTEX:{" "}
            <strong className={readiness.artexOk ? "text-emerald-400" : "text-amber-400"}>
              {readiness.artexOk ? "CONNECTED (8787)" : "LOCAL FALLBACK"}
            </strong>
            {" · "}CLI Binaries:{" "}
            <strong className="text-slate-200 tabular-nums">
              {readiness.toolsInstalled ?? 0}/{readiness.toolsTotal ?? 0}
            </strong>
          </span>
        </div>
        <button
          type="button"
          onClick={() => void refreshReadiness()}
          disabled={readiness.loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/40 text-slate-200 font-semibold whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${readiness.loading ? "animate-spin" : ""}`} />
          <span>فحص البيئة الآن</span>
        </button>
      </section>

      {/* Sub-Navigation Segmented Bar */}
      <div className="flex flex-wrap gap-1.5 p-1 rounded-lg bg-[#0d131d] border border-[#1f2b3c] text-xs w-fit">
        {[
          { id: "timeline" as const, label: "الخط الزمني للأصل" },
          { id: "explainer" as const, label: "شرح وإصلاح الثغرات" },
          { id: "diff" as const, label: "المقارنة الزمنية" },
          { id: "bounty" as const, label: "تقارير Bug Bounty والتصدير" },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setSubTab(t.id)}
            className={`px-3.5 py-2 rounded-md font-semibold cursor-pointer transition-colors ${
              subTab === t.id
                ? "bg-cyan-600 text-slate-950"
                : "text-slate-300 hover:text-white"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: Asset Intelligence Timeline */}
      {subTab === "timeline" && (
        <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs">
            <label className="md:col-span-4 space-y-1">
              <span className="text-slate-400">الأصل المراد تتبعه</span>
              <select
                dir="ltr"
                value={activeAsset?.id ?? ""}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 font-mono text-white"
              >
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.value} ({a.type})
                  </option>
                ))}
              </select>
            </label>
            <label className="md:col-span-3 space-y-1">
              <span className="text-slate-400">تصفية نوع السجل</span>
              <select
                value={timelineKind}
                onChange={(e) => setTimelineKind(e.target.value as "all" | TimelineEventKind)}
                className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
              >
                <option value="all">جميع السجلات</option>
                {(Object.keys(KIND_LABELS) as TimelineEventKind[]).map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABELS[k]}
                  </option>
                ))}
              </select>
            </label>
            <label className="md:col-span-5 space-y-1">
              <span className="text-slate-400">بحث فوري داخل الخط الزمني</span>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute right-3 top-2.5" />
                <input
                  value={timelineSearch}
                  onChange={(e) => setTimelineSearch(e.target.value)}
                  placeholder="ابحث عن CWE أو خدمة أو مسار..."
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] pr-9 pl-3 py-2 text-white"
                />
              </div>
            </label>
          </div>

          <div className="divide-y divide-[#1f2b3c]/70 border-t border-[#1f2b3c]">
            {filteredTimeline.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-500">
                لا توجد أحداث مطابقة لهذا الأصل حالياً. استورد تقارير أو أدلة HTTP/HAR لإثراء الخط الزمني.
              </div>
            ) : (
              filteredTimeline.map((ev) => (
                <article key={ev.id} className="py-3.5 flex flex-col sm:flex-row sm:items-start justify-between gap-2 text-xs">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      <span className="text-cyan-400 font-semibold">{KIND_LABELS[ev.kind]}</span>
                      {ev.ref && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono" dir="ltr">{ev.ref}</span>
                        </>
                      )}
                      {ev.severity && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono uppercase text-amber-300" dir="ltr">{ev.severity}</span>
                        </>
                      )}
                    </div>
                    <h3 className="font-bold text-white">{ev.title}</h3>
                    <p className="text-slate-300 leading-relaxed">{ev.detail}</p>
                  </div>
                  <div className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-500 shrink-0 tabular-nums" dir="ltr">
                    <Clock className="w-3 h-3" />
                    {ev.timestamp.slice(0, 16).replace("T", " ")}
                  </div>
                </article>
              ))
            )}
          </div>
        </section>
      )}

      {/* TAB 2: AI Finding Explainer & Remediation Copilot */}
      {subTab === "explainer" && (
        <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          <div className="xl:col-span-5 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3 text-xs">
            <h2 className="text-sm font-bold text-white border-b border-[#1f2b3c] pb-2">
              اختيار النتيجة للتحليل والشرح
            </h2>

            {pentestFindings.length > 0 && (
              <label className="block space-y-1">
                <span className="text-slate-400">اختر من نتائج المنصة ({pentestFindings.length})</span>
                <select
                  value={selectedFindingId}
                  onChange={(e) => setSelectedFindingId(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
                >
                  <option value="">-- أو أدخل ملاحظة يدوياً بالأسفل --</option>
                  {pentestFindings.map((f) => (
                    <option key={f.id} value={f.id}>
                      [{f.severity.toUpperCase()}] {f.title} ({f.target})
                    </option>
                  ))}
                </select>
              </label>
            )}

            {(!selectedFindingId || pentestFindings.length === 0) && (
              <div className="space-y-2.5 pt-1">
                <label className="block space-y-1">
                  <span className="text-slate-400">عنوان الملاحظة</span>
                  <input
                    value={customTitle}
                    onChange={(e) => setCustomTitle(e.target.value)}
                    className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
                  />
                </label>
                <div className="grid grid-cols-3 gap-2">
                  <label className="space-y-1">
                    <span className="text-slate-400">CWE</span>
                    <input
                      dir="ltr"
                      value={customCwe}
                      onChange={(e) => setCustomCwe(e.target.value)}
                      className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2.5 py-2 font-mono text-white"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-400">الخطورة</span>
                    <select
                      value={customSeverity}
                      onChange={(e) => setCustomSeverity(e.target.value)}
                      className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2 py-2 text-white"
                    >
                      <option value="critical">critical</option>
                      <option value="high">high</option>
                      <option value="medium">medium</option>
                      <option value="low">low</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-400">الهدف</span>
                    <input
                      dir="ltr"
                      value={customTarget}
                      onChange={(e) => setCustomTarget(e.target.value)}
                      className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2 py-2 font-mono text-[11px] text-white"
                    />
                  </label>
                </div>
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleExplainFinding()}
              disabled={explaining}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-slate-950 font-bold cursor-pointer"
            >
              {explaining ? <Loader2 className="w-4 h-4 animate-spin" /> : <Sparkles className="w-4 h-4" />}
              <span>تحليل السبب الجذري وخطة الإصلاح</span>
            </button>
          </div>

          <div className="xl:col-span-7 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4 text-xs">
            {explainError && (
              <div className="rounded-lg border border-red-500/40 bg-red-950/25 p-3 text-red-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{explainError}</span>
              </div>
            )}

            {explainResult ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2b3c] pb-2.5">
                  <span className="font-bold text-white text-sm">{selectedFindingObj.title}</span>
                  <span className="font-mono text-[10px] text-cyan-300" dir="ltr">
                    {explainResult.mode === "gemini_api" ? "GEMINI API LIVE" : "LOCAL CWE RULES"}
                  </span>
                </div>
                <p className="text-[11px] text-amber-200/90">{explainResult.notice}</p>
                <div className="space-y-3">
                  <div>
                    <div className="font-bold text-cyan-300 mb-1">السبب الجذري</div>
                    <p className="text-slate-200 leading-relaxed">{explainResult.rootCause}</p>
                  </div>
                  <div>
                    <div className="font-bold text-red-300 mb-1">الأثر الأمني</div>
                    <p className="text-slate-200 leading-relaxed">{explainResult.impact}</p>
                  </div>
                  <div>
                    <div className="font-bold text-emerald-300 mb-1">خطوات الإصلاح الموصى بها</div>
                    <ul className="space-y-1 text-slate-200 list-disc list-inside">
                      {explainResult.remediationSteps.map((s, i) => (
                        <li key={i}>{s}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <div className="font-bold text-slate-200 mb-1">قائمة التحقق البشري الآمن</div>
                    <ul className="space-y-1 text-slate-300 list-disc list-inside">
                      {explainResult.verificationChecklist.map((s, i) => (
                        <li key={i}>{s}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </>
            ) : (
              <div className="py-12 text-center text-slate-500">
                اختر أي ملاحظة واضغط «تحليل السبب الجذري وخطة الإصلاح» للحصول على شرح عربي موثق بالأدلة دون أي حمولات هجومية.
              </div>
            )}
          </div>
        </section>
      )}

      {/* TAB 3: Time-Series Scan Diff & Retest Matrix */}
      {subTab === "diff" && (
        <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4 text-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1f2b3c] pb-3">
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <GitCompareArrows className="w-4 h-4 text-cyan-400" />
              <span>لقطات الفحص والمقارنة الزمنية</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={snapshotLabel}
                onChange={(e) => setSnapshotLabel(e.target.value)}
                placeholder="اسم اللقطة (مثال: الجولة 2)"
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-1.5 text-white"
              />
              <button
                type="button"
                onClick={handleSaveSnapshot}
                className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold cursor-pointer"
              >
                حفظ لقطة حالية ({pentestFindings.length})
              </button>
            </div>
          </div>

          {snapshots.length >= 2 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-400">خط الأساس (الأقدم)</span>
                <select
                  value={baseSnapId}
                  onChange={(e) => setBaseSnapId(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
                >
                  {snapshots.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label} ({s.findings.length} · Risk {s.riskScore})
                    </option>
                  ))}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">الفحص المقارَن (الأحدث)</span>
                <select
                  value={currSnapId}
                  onChange={(e) => setCurrSnapId(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
                >
                  {snapshots.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label} ({s.findings.length} · Risk {s.riskScore})
                    </option>
                  ))}
                </select>
              </label>
            </div>
          )}

          {activeDiff ? (
            <div className="space-y-3">
              <div className="text-slate-300 font-mono" dir="ltr">
                {activeDiff.baselineLabel} → {activeDiff.currentLabel} · Risk Delta:{" "}
                <strong className={activeDiff.riskDelta > 0 ? "text-red-400" : activeDiff.riskDelta < 0 ? "text-emerald-400" : "text-slate-300"}>
                  {activeDiff.riskDelta > 0 ? `+${activeDiff.riskDelta}` : activeDiff.riskDelta}
                </strong>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="rounded-lg border border-red-500/35 bg-red-950/20 p-3">
                  <div className="font-bold text-red-300 mb-1">جديدة ({activeDiff.newFindings.length})</div>
                  {activeDiff.newFindings.length === 0 ? "لا توجد ثغرات جديدة." : activeDiff.newFindings.slice(0, 6).map((f) => <div key={f.id}>• {f.title}</div>)}
                </div>
                <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3">
                  <div className="font-bold text-amber-300 mb-1">مستمرة ({activeDiff.persistentFindings.length})</div>
                  {activeDiff.persistentFindings.length === 0 ? "لا توجد عناصر مستمرة." : activeDiff.persistentFindings.slice(0, 6).map((f) => <div key={f.id}>• {f.title}</div>)}
                </div>
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 p-3">
                  <div className="font-bold text-emerald-300 mb-1">مُعالجة ({activeDiff.resolvedFindings.length})</div>
                  {activeDiff.resolvedFindings.length === 0 ? "لا توجد عناصر مُغلقة." : activeDiff.resolvedFindings.slice(0, 6).map((f) => <div key={f.id}>• {f.title}</div>)}
                </div>
              </div>
            </div>
          ) : (
            <div className="py-8 text-center text-slate-500">
              احفظ لقطتين على الأقل لمقارنة الثغرات الجديدة والمستمرة والمُعالجة مع مؤشر تغيّر الخطورة.
            </div>
          )}

          {snapshots.length > 0 && (
            <div className="divide-y divide-[#1f2b3c]/70 border-t border-[#1f2b3c] pt-2">
              {snapshots.map((s) => (
                <div key={s.id} className="py-2 flex items-center justify-between gap-2">
                  <div>
                    <span className="font-semibold text-white">{s.label}</span>
                    <span className="font-mono text-[10px] text-slate-500 mr-2" dir="ltr">
                      {s.createdAt.slice(0, 16).replace("T", " ")} · {s.findings.length} findings · risk {s.riskScore}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => persistSnapshots(snapshots.filter((x) => x.id !== s.id))}
                    aria-label="حذف اللقطة"
                    className="text-slate-500 hover:text-red-400 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* TAB 4: Bug Bounty Report Studio & Unified Self-Hosted Export Pack */}
      {subTab === "bounty" && (
        <div className="space-y-5">
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1f2b3c] pb-3">
              <div className="flex items-center gap-2 text-sm font-bold text-white">
                <FileText className="w-4 h-4 text-cyan-400" />
                <span>قوالب تسليم برامج Bug Bounty</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(["hackerone", "bugcrowd", "intigriti", "executive_html"] as BugBountyFormat[]).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => setBbFormat(fmt)}
                    className={`px-3 py-1.5 rounded-md font-semibold cursor-pointer ${
                      bbFormat === fmt
                        ? "bg-red-600 text-white"
                        : "bg-[#070b11] border border-[#1f2b3c] text-slate-300"
                    }`}
                  >
                    {fmt === "executive_html" ? "HTML للطباعة" : fmt.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <pre
              dir="ltr"
              className="rounded-lg border border-[#1f2b3c] bg-[#05080d] p-4 max-h-80 overflow-auto font-mono text-[11px] text-slate-200 whitespace-pre-wrap"
            >
              {bountyPreview}
            </pre>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => copyText("bounty", bountyPreview)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 text-cyan-200 font-semibold cursor-pointer"
              >
                {copiedKey === "bounty" ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>نسخ القالب</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    bountyPreview,
                    `conquer4-${bbFormat}.${bbFormat === "executive_html" ? "html" : "md"}`,
                    bbFormat === "executive_html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8"
                  )
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>تنزيل التقرير</span>
              </button>
            </div>
          </section>

          {/* Unified Executive All-In-One Report */}
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1f2b3c] pb-2.5">
              <div>
                <h2 className="text-sm font-bold text-white">
                  التقرير التنفيذي الموحد (Pentest + SAST + الأصول + Diff)
                </h2>
                <div className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                  مؤشر المخاطر التراكمي: <strong className="text-cyan-300 font-mono">{executiveReport.riskScore}</strong> · مراجعات الكود: {codeReviews.length} · نتائج الفحص: {pentestFindings.length}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    downloadFile(
                      executiveReport.markdown,
                      "conquer4-executive-report.md",
                      "text/markdown;charset=utf-8"
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/30 text-cyan-200 font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>تنزيل Markdown موحّد</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    downloadFile(
                      executiveReport.html,
                      "conquer4-executive-report.html",
                      "text/html;charset=utf-8"
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>تنزيل التقرير التنفيذي HTML</span>
                </button>
              </div>
            </div>
          </section>

          {/* Self-Hosted Export Pack */}
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3 text-xs">
            <h2 className="text-sm font-bold text-white border-b border-[#1f2b3c] pb-2">
              حزمة التصدير للاستضافة الذاتية على Kali Linux / PostgreSQL
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
              <a
                href="/api/conquer/bootstrap/script"
                download="bootstrap_kali.sh"
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3 flex items-center justify-between text-slate-200"
              >
                <span className="font-mono text-[11px]" dir="ltr">bootstrap_kali.sh</span>
                <Download className="w-3.5 h-3.5 text-cyan-400" />
              </a>
              <a
                href="/api/conquer/containers/compose"
                download="docker-compose.conquer4.yml"
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3 flex items-center justify-between text-slate-200"
              >
                <span className="font-mono text-[11px]" dir="ltr">docker-compose.yml</span>
                <Download className="w-3.5 h-3.5 text-cyan-400" />
              </a>
              <button
                type="button"
                onClick={() => downloadFile(generatePostgresSchemaSql(), "conquer4-postgres.sql", "application/sql;charset=utf-8")}
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-emerald-500/50 p-3 flex items-center justify-between text-slate-200 cursor-pointer"
              >
                <span className="font-mono text-[11px]" dir="ltr">postgres.sql</span>
                <Download className="w-3.5 h-3.5 text-emerald-400" />
              </button>
              <button
                type="button"
                onClick={() => downloadFile(exportGuardrailPolicyJson(policy, 30), "conquer4-guardrail-policy.json", "application/json;charset=utf-8")}
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-amber-500/50 p-3 flex items-center justify-between text-slate-200 cursor-pointer"
              >
                <span className="font-mono text-[11px]" dir="ltr">policy.json</span>
                <Download className="w-3.5 h-3.5 text-amber-400" />
              </button>
              <button
                type="button"
                onClick={() => downloadFile(generateGoArtexBridgeSpecJson(), "conquer4-go-bridge-contract.json", "application/json;charset=utf-8")}
                className="rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-red-500/50 p-3 flex items-center justify-between text-slate-200 cursor-pointer"
              >
                <span className="font-mono text-[11px]" dir="ltr">go-bridge.json</span>
                <Download className="w-3.5 h-3.5 text-red-400" />
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
