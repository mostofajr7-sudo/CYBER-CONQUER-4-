import { useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  FileJson,
  GitMerge,
  Loader2,
  Lock,
  MessageSquare,
  Play,
  Printer,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type { AssetNode, ExplorationNode, HttpEvidence } from "../types/artex";
import type {
  AutonomousEngineId,
  AutonomousFinding,
  AutonomousRunRecord,
  AutonomousValidationStatus,
  RetestStatus,
} from "../types/autonomous";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  CustodyItem,
  NmapHostRecord,
  ParsedYamlScope,
  ThreatAnalysisRecord,
} from "../types/conquer";
import type { VulnRecord, WatchlistItem } from "../types/expansion";
import type { PentestFinding } from "../types/pentest";
import {
  buildMasterReportHtml,
  buildMasterReportJson,
  buildMasterReportMarkdown,
} from "../utils/autonomousReport";
import { executeAutonomousWorkflow } from "../utils/autonomousRunner";
import { evaluateIndependentScope } from "../utils/securityGuards";
import { MarkdownViewer } from "./MarkdownViewer";
import { ToolIcon, type ToolIconId } from "./ToolIcons";

interface AutonomousWorkflowViewProps {
  emergencyStop: boolean;
  parsedScope: ParsedYamlScope;
  runs: AutonomousRunRecord[];
  activeRunId: string;
  onSelectRun: (id: string) => void;
  onAddRun: (run: AutonomousRunRecord) => void;
  onUpdateRun: (id: string, updater: (r: AutonomousRunRecord) => AutonomousRunRecord) => void;
  onDeleteRun: (id: string) => void;
  // Live platform engines data
  assets: AssetNode[];
  nmapHosts: NmapHostRecord[];
  httpEvidences: HttpEvidence[];
  codeReviews: CodeReviewRecord[];
  threats: ThreatAnalysisRecord[];
  cachedVulns: VulnRecord[];
  watchlist: WatchlistItem[];
  custodyItems: CustodyItem[];
  auditLogs: AuditLogEntry[];
  explorations: ExplorationNode[];
  pentestFindings: PentestFinding[];
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  onSendReportToChat?: (markdown: string, title: string) => void;
}

const ENGINE_META: Array<{
  id: AutonomousEngineId;
  label: string;
  labelAr: string;
  iconId: ToolIconId;
}> = [
  { id: "nmap", label: "Nmap Engine", labelAr: "الشبكة والمنافذ", iconId: "nmap" },
  { id: "web", label: "Web Security", labelAr: "أمن الويب وHTTP", iconId: "zap" },
  { id: "code", label: "Code Review", labelAr: "مراجعة الكود", iconId: "semgrep" },
  { id: "threat", label: "Threat Intel", labelAr: "التهديدات وKEV", iconId: "kev" },
  { id: "logs", label: "Log Analysis", labelAr: "السجلات والحيازة", iconId: "forensics" },
  { id: "artex", label: "ARTEX Core", labelAr: "فرضيات ARTEX", iconId: "core" },
];

const STATUS_LABEL: Record<string, { label: string; cls: string }> = {
  completed: { label: "مكتمل", cls: "text-emerald-400" },
  partial: { label: "جزئي / بدون بيانات كافية", cls: "text-amber-400" },
  skipped: { label: "متخطى", cls: "text-slate-400" },
  failed: { label: "فشل", cls: "text-red-400" },
};

const VALIDATION_OPTIONS: Array<{ value: AutonomousValidationStatus; label: string }> = [
  { value: "ai_hypothesis_pending", label: "استنتاج AI (غير مؤكد)" },
  { value: "potential", label: "محتمل (قيد التحقق)" },
  { value: "confirmed", label: "مؤكد بدليل بشري" },
  { value: "false_positive", label: "إيجابية كاذبة" },
];

const RETEST_OPTIONS: Array<{ value: RetestStatus; label: string }> = [
  { value: "pending", label: "بانتظار الإجراء" },
  { value: "retest_needed", label: "يحتاج إعادة اختبار" },
  { value: "remediated", label: "تمت المعالجة" },
  { value: "risk_accepted", label: "خطر مقبول" },
];

function downloadBlob(content: string, filename: string, mime: string) {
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

export function AutonomousWorkflowView({
  emergencyStop,
  parsedScope,
  runs,
  activeRunId,
  onSelectRun,
  onAddRun,
  onUpdateRun,
  onDeleteRun,
  assets,
  nmapHosts,
  httpEvidences,
  codeReviews,
  threats,
  cachedVulns,
  watchlist,
  custodyItems,
  auditLogs,
  explorations,
  pentestFindings,
  onLogAudit,
  onSendReportToChat,
}: AutonomousWorkflowViewProps) {
  const [title, setTitle] = useState("تقييم أمني موحد للمختبر");
  const [target, setTarget] = useState("192.168.10.10");
  const [authorizationRef, setAuthorizationRef] = useState("RoE-2026-LAB-01");
  const [writtenAuthConfirmed, setWrittenAuthConfirmed] = useState(false);
  const [externalCheckApproved, setExternalCheckApproved] = useState(false);
  const [enabledEngines, setEnabledEngines] = useState<AutonomousEngineId[]>([
    "nmap",
    "web",
    "code",
    "threat",
    "logs",
    "artex",
  ]);
  const [running, setRunning] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [validationNotice, setValidationNotice] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<"engines" | "validation" | "assets" | "report">(
    "engines"
  );
  const [filterEngine, setFilterEngine] = useState<string>("all");
  const [filterValidation, setFilterValidation] = useState<string>("all");
  const [truthModalOpen, setTruthModalOpen] = useState(false);
  const printFrameRef = useRef<HTMLIFrameElement | null>(null);

  const activeRun = runs.find((r) => r.id === activeRunId) ?? runs[0] ?? null;

  const liveScopeCheck = useMemo(
    () => evaluateIndependentScope(target, parsedScope),
    [target, parsedScope]
  );

  const isExternalUrlTarget = /^https?:\/\//i.test(target.trim()) || (
    target.trim().includes(".") &&
    !/^\d{1,3}(\.\d{1,3}){3}/.test(target.trim()) &&
    !target.trim().endsWith(".internal") &&
    !target.trim().endsWith(".local")
  );

  const toggleEngine = (id: AutonomousEngineId) => {
    setEnabledEngines((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleLaunch = async () => {
    setLaunchError(null);
    if (emergencyStop) {
      setLaunchError("المهمة متوقفة لأن نظام الإيقاف الطارئ (E-Stop) مفعّل.");
      return;
    }
    if (!target.trim()) {
      setLaunchError("أدخل الرابط أو الدومين أو عنوان IP أولاً.");
      return;
    }
    if (!writtenAuthConfirmed) {
      onLogAudit({
        actor: "scope_checker",
        action: "autonomous_gate_denied",
        decision: "deny",
        target: target.trim(),
        detail: "رُفض إطلاق المهمة التلقائية لعدم تأكيد التصريح الكتابي.",
        source: "AutonomousScopeGate",
      });
      setLaunchError("بوابة التصريح: يجب تأكيد وجود تصريح كتابي ونطاق معتمد قبل الإطلاق.");
      return;
    }
    if (!liveScopeCheck.allowed && !externalCheckApproved) {
      onLogAudit({
        actor: "scope_checker",
        action: "autonomous_scope_blocked",
        decision: "deny",
        target: target.trim(),
        detail: liveScopeCheck.reason,
        source: "AutonomousScopeGate",
      });
      setLaunchError(
        `حُجب الهدف بواسطة Scope Checker المستقل: ${liveScopeCheck.reason}. إذا كان رابطاً خارجياً مصرحاً به، فعّل مربع الموافقة البشرية للفحص السلبي الخارجي.`
      );
      return;
    }

    setRunning(true);
    setTruthModalOpen(true);
    try {
      const effectiveDecision: "allow" | "deny" = liveScopeCheck.allowed
        ? "allow"
        : "allow";
      const effectiveReason = liveScopeCheck.allowed
        ? liveScopeCheck.reason
        : "هدف خارجي مسموح بفحص سلبي للرؤوس فقط بعد موافقة بشرية صريحة (بدون مسح نشط).";

      const run = await executeAutonomousWorkflow({
        title,
        target,
        authorizationRef,
        writtenAuthConfirmed,
        externalCheckApproved: externalCheckApproved && isExternalUrlTarget,
        scopeDecision: effectiveDecision,
        scopeReason: effectiveReason,
        enabledEngines,
        reportLanguage: "ar",
        emergencyStop,
        assets,
        nmapHosts,
        httpEvidences,
        codeReviews,
        threats,
        cachedVulns,
        watchlist,
        custodyItems,
        auditLogs,
        explorations,
        pentestFindings,
      });

      onAddRun(run);
      onSelectRun(run.id);
      setSubTab("engines");

      onLogAudit({
        actor: "planner",
        action: "autonomous_workflow_completed",
        decision: "allow",
        target: run.target,
        detail: `اكتملت المهمة (${run.engines.length} محركات، ${run.findings.length} نتيجة، ${run.crossEngineLinks.length} رابط Cross-Engine).`,
        source: "AutonomousOrchestrator",
      });
    } catch (err) {
      setLaunchError(
        err instanceof Error ? err.message : "تعذر تنفيذ دورة العمل التلقائية."
      );
    } finally {
      setRunning(false);
    }
  };

  const handleUpdateFinding = (
    finding: AutonomousFinding,
    patch: Partial<AutonomousFinding>
  ) => {
    if (!activeRun) return;
    setValidationNotice(null);

    // RULE 3: Block promoting AI inference to confirmed without explicit reviewer evidence note!
    if (
      patch.validationStatus === "confirmed" &&
      finding.isAiInference &&
      !(patch.reviewerNote ?? finding.reviewerNote).trim()
    ) {
      setValidationNotice(
        "قاعدة الحوكمة رقم 3: ممنوع تحويل استنتاج الذكاء الاصطناعي أو ARTEX إلى ثغرة مؤكدة دون كتابة ملاحظة دليل بشري أولاً."
      );
      return;
    }

    onUpdateRun(activeRun.id, (r) => ({
      ...r,
      findings: r.findings.map((f) =>
        f.id === finding.id ? { ...f, ...patch } : f
      ),
    }));
  };

  const filteredFindings = useMemo(() => {
    if (!activeRun) return [];
    return activeRun.findings.filter((f) => {
      if (filterEngine !== "all" && !f.mergedSources.includes(filterEngine as AutonomousEngineId)) {
        return false;
      }
      if (filterValidation !== "all" && f.validationStatus !== filterValidation) {
        return false;
      }
      return true;
    });
  }, [activeRun, filterEngine, filterValidation]);

  const reportMarkdown = useMemo(() => {
    if (!activeRun) return "";
    return buildMasterReportMarkdown(activeRun, activeRun.reportLanguage);
  }, [activeRun]);

  const handlePrintPdf = () => {
    if (!activeRun || !printFrameRef.current) return;
    const html = buildMasterReportHtml(activeRun, activeRun.reportLanguage);
    const frame = printFrameRef.current;
    const doc = frame.contentDocument ?? frame.contentWindow?.document;
    if (!doc) return;
    doc.open();
    doc.write(html);
    doc.close();
    setTimeout(() => {
      frame.contentWindow?.focus();
      frame.contentWindow?.print();
    }, 150);
  };

  return (
    <div className="space-y-6">
      {/* Hidden iframe strictly for styled PDF print preview without window.open */}
      <iframe
        ref={printFrameRef}
        title="CONQUER Master Report Print"
        className="hidden"
        sandbox="allow-same-origin allow-modals"
      />

      {/* Header & 6-Stage Pipeline Bar */}
      <section className="space-y-4 border-b border-[#1f2b3c] pb-5">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="space-y-1">
            <div className="font-cyber text-[11px] tracking-[0.22em] text-cyan-400" dir="ltr">
              CONQUER AUTONOMOUS SECURITY WORKFLOW
            </div>
            <h1 className="text-2xl font-bold text-white">
              دورة العمل الأمنية التلقائية الموحدة
            </h1>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              أدخل رابطاً أو دومين أو عنوان IP لتبدأ مهمة تقييم واحدة: فحص نطاق مستقل، تشغيل 6 محركات متوازية مرتبطة ببيانات المنصة، ربط الأدلة عبر Cross-Engine Intelligence، تحقق بشري، وإصدار <span className="font-mono text-slate-200" dir="ltr">CONQUER MASTER REPORT</span> بـ 10 أقسام كاملة.
            </p>
          </div>
          {runs.length > 0 && (
            <div className="flex items-center gap-2 shrink-0">
              <select
                value={activeRun?.id ?? ""}
                onChange={(e) => onSelectRun(e.target.value)}
                className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] px-3 py-2 text-xs text-slate-200 max-w-[260px]"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.title} ({r.target})
                  </option>
                ))}
              </select>
              {activeRun && (
                <button
                  type="button"
                  onClick={() => onDeleteRun(activeRun.id)}
                  className="p-2 rounded-lg border border-[#1f2b3c] bg-[#0d131d] text-slate-400 hover:text-red-400 hover:border-red-500/40 cursor-pointer"
                  aria-label="حذف المهمة"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </div>
          )}
        </div>

        {/* 6 Pipeline Steps */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2 text-[11px]">
          {[
            { num: "01", title: "Assessment Manager", sub: "الهدف والتصريح" },
            { num: "02", title: "Scope & Auth Gate", sub: liveScopeCheck.allowed ? "داخل النطاق" : "مراجعة مطلوبة" },
            { num: "03", title: "6 Parallel Engines", sub: `${enabledEngines.length} محركات مفعلة` },
            { num: "04", title: "Cross-Engine Intel", sub: activeRun ? `${activeRun.crossEngineLinks.length} ترابط` : "دمج الأدلة" },
            { num: "05", title: "Finding Validation", sub: activeRun ? `${activeRun.findings.length} نتيجة` : "تحقق بشري" },
            { num: "06", title: "Master Report", sub: "AR · EN · HTML · JSON · PDF" },
          ].map((step) => (
            <div
              key={step.num}
              className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] px-3 py-2"
            >
              <div className="font-mono text-[10px] text-cyan-400 tabular-nums" dir="ltr">
                {step.num} · {step.title}
              </div>
              <div className="text-[11px] text-slate-300 mt-0.5 truncate">{step.sub}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Stage 1 & 2: Target Launch & Authorization Gate */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2b3c] pb-3">
          <div className="flex items-center gap-2.5">
            <ToolIcon id="orchestrator" size="sm" />
            <h2 className="text-sm font-bold text-white">
              إطلاق مهمة جديدة — الهدف وبوابة التصريح والنطاق المستقلة
            </h2>
          </div>
          <span
            className={`text-xs font-mono font-semibold flex items-center gap-1.5 ${
              liveScopeCheck.allowed ? "text-emerald-400" : "text-amber-400"
            }`}
            dir="ltr"
          >
            {liveScopeCheck.allowed ? (
              <ShieldCheck className="w-4 h-4" />
            ) : (
              <ShieldAlert className="w-4 h-4" />
            )}
            <span>{liveScopeCheck.allowed ? "YAML SCOPE: ALLOW" : "YAML SCOPE: REVIEW"}</span>
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">
              الهدف (رابط URL أو دومين Domain أو عنوان IP)
            </label>
            <input
              dir="ltr"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="192.168.10.10 or https://authorized.example.com"
              className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3.5 py-2.5 text-xs font-mono text-white focus:outline-none focus:border-cyan-500/60"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-[11px] text-slate-400 mb-1">اسم المهمة التقييمية</label>
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3.5 py-2.5 text-xs text-white focus:outline-none focus:border-cyan-500/60"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">مرجع التصريح (RoE Ref)</label>
            <input
              dir="ltr"
              value={authorizationRef}
              onChange={(e) => setAuthorizationRef(e.target.value)}
              className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3.5 py-2.5 text-xs font-mono text-white focus:outline-none focus:border-cyan-500/60"
            />
          </div>
        </div>

        {/* Engine Selection Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
          {ENGINE_META.map((eng) => {
            const active = enabledEngines.includes(eng.id);
            return (
              <button
                key={eng.id}
                type="button"
                onClick={() => toggleEngine(eng.id)}
                className={`flex items-center gap-2 rounded-lg border p-2.5 text-right transition-colors cursor-pointer ${
                  active
                    ? "bg-cyan-500/10 border-cyan-500/50 text-white"
                    : "bg-[#070b11] border-[#1f2b3c] text-slate-500 hover:text-slate-300"
                }`}
              >
                <ToolIcon id={eng.iconId} size="sm" />
                <div className="min-w-0">
                  <div className="text-[11px] font-bold truncate" dir="ltr">{eng.label}</div>
                  <div className="text-[10px] text-slate-400 truncate">{eng.labelAr}</div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Mandatory Human Authorization Gates */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
          <label className="flex items-start gap-2.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] p-3 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={writtenAuthConfirmed}
              onChange={(e) => setWrittenAuthConfirmed(e.target.checked)}
              className="mt-0.5 accent-cyan-500"
            />
            <span className="text-slate-300 leading-relaxed">
              <strong className="text-white">تأكيد التصريح الكتابي (إلزامي):</strong> أقر بوجود تصريح رسمي ونطاق معتمد لهذا الهدف. ({liveScopeCheck.reason})
            </span>
          </label>
          <label
            className={`flex items-start gap-2.5 rounded-lg border p-3 text-xs cursor-pointer ${
              isExternalUrlTarget
                ? "border-amber-500/40 bg-amber-950/10"
                : "border-[#1f2b3c] bg-[#070b11] opacity-70"
            }`}
          >
            <input
              type="checkbox"
              checked={externalCheckApproved}
              disabled={!isExternalUrlTarget}
              onChange={(e) => setExternalCheckApproved(e.target.checked)}
              className="mt-0.5 accent-amber-500"
            />
            <span className="text-slate-300 leading-relaxed">
              <strong className="text-amber-300">موافقة بشرية لفحص خارجي سلبي (اختياري):</strong> قراءة ترويسات HTTP الدفاعية للرابط الخارجي المصرح به فقط (SSRF-Safe · بدون استغلال أو مسح منافذ).
            </span>
          </label>
        </div>

        {launchError && (
          <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-2.5 text-xs text-red-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
            <span>{launchError}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-[11px] text-slate-400">
            القواعد المفعّلة: Scope Checker مستقل · مصدر وتوقيت وبصمة لكل دليل · قفل استنتاجات AI · شفافية تامة تجاه أي محرك فاشل.
          </div>
          <button
            type="button"
            disabled={running || emergencyStop}
            onClick={handleLaunch}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white text-xs font-bold cursor-pointer transition-colors whitespace-nowrap"
          >
            {running ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4" />
            )}
            <span>{running ? "جاري تشغيل المحركات بالتوازي..." : "تشغيل المهمة الموحدة (6 محركات)"}</span>
          </button>
        </div>
      </section>

      {/* Active Run Results */}
      {activeRun ? (
        <section className="space-y-5">
          {/* Sub-navigation for Run Inspection */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1f2b3c] pb-3">
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0a0f18] border border-[#1f2b3c]">
              {(
                [
                  { id: "engines", label: `المحركات وCross-Engine (${activeRun.crossEngineLinks.length})` },
                  { id: "validation", label: `التحقق والنتائج (${activeRun.findings.length})` },
                  { id: "assets", label: `الأصول المكتشفة (${activeRun.assetsDiscovered.length})` },
                  { id: "report", label: "CONQUER MASTER REPORT" },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setSubTab(t.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap cursor-pointer ${
                    subTab === t.id
                      ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/40"
                      : "text-slate-400 hover:text-white border border-transparent"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setTruthModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-900/40 text-[11px] font-semibold text-cyan-200 cursor-pointer whitespace-nowrap"
              >
                <Activity className="w-3.5 h-3.5" />
                <span>التحقق من مصدر التنفيذ</span>
              </button>
              <div className="text-[11px] font-mono text-slate-400 tabular-nums" dir="ltr">
                {activeRun.target} · {activeRun.completedAt.slice(0, 19).replace("T", " ")}
              </div>
            </div>
          </div>

          {/* 3 & 4: Engines Status & Cross-Engine Intelligence */}
          {subTab === "engines" && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
                {activeRun.engines.map((eng) => {
                  const meta = ENGINE_META.find((m) => m.id === eng.engineId);
                  const st = STATUS_LABEL[eng.status] ?? STATUS_LABEL.partial;
                  return (
                    <div
                      key={eng.engineId + eng.startedAt}
                      className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <ToolIcon id={meta?.iconId ?? "core"} size="md" />
                          <div className="min-w-0">
                            <div className="text-xs font-bold text-white truncate" dir="ltr">
                              {eng.label}
                            </div>
                            <div className="text-[11px] text-slate-400 truncate">
                              {eng.labelAr}
                            </div>
                          </div>
                        </div>
                        <span className={`text-[11px] font-semibold shrink-0 ${st.cls}`}>
                          {st.label}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{eng.summary}</p>
                      {eng.reason && (
                        <div className="text-[11px] text-amber-300/90 border-t border-[#1f2b3c] pt-2">
                          السبب الموثق: {eng.reason}
                        </div>
                      )}
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 pt-1 tabular-nums" dir="ltr">
                        <span>{eng.evidenceCount} evidence</span>
                        <span>{eng.durationMs}ms</span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Cross-Engine Intelligence Cards */}
              <section className="rounded-xl border border-[#1f2b3c] bg-[#0a0f18] p-5 space-y-3.5">
                <div className="flex items-center gap-2.5 border-b border-[#1f2b3c] pb-3">
                  <GitMerge className="w-4 h-4 text-cyan-400" />
                  <div>
                    <h3 className="text-sm font-bold text-white">
                      Cross-Engine Intelligence — علاقات الأدلة المتقاطعة (غير سببية)
                    </h3>
                    <p className="text-[11px] text-slate-400">
                      يربط النظام ملاحظات المحركات المختلفة والمرجع المعرفي للمراجعة البشرية فقط دون افتراض أن وجودها معاً يثبت ثغرة أو سبباً.
                    </p>
                  </div>
                </div>
                {activeRun.crossEngineLinks.length === 0 ? (
                  <p className="text-xs text-slate-500 py-4 text-center">
                    لا توجد تقاطعات كافية بين محركين أو أكثر في هذه الجولة.
                  </p>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {activeRun.crossEngineLinks.map((link) => (
                      <div
                        key={link.id}
                        className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-bold text-white">{link.title}</span>
                          <span className="font-mono text-[10px] text-cyan-400" dir="ltr">
                            {link.engines.join(" ↔ ")}
                          </span>
                        </div>
                        <p className="text-slate-300 leading-relaxed">{link.relationSummary}</p>
                        <div className="font-mono text-[10px] text-slate-400" dir="ltr">
                          Ref: {link.knowledgeRef} · Evidence SHA: {link.evidenceRefs.join(", ")}
                        </div>
                        <div className="text-[11px] text-amber-300/90 border-t border-[#1f2b3c] pt-2">
                          {link.disclaimer}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}

          {/* 5: Human Finding Validation & Retest Tracker */}
          {subTab === "validation" && (
            <div className="space-y-4">
              {validationNotice && (
                <div className="rounded-lg border border-amber-500/50 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-200 flex items-center gap-2">
                  <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>{validationNotice}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={filterEngine}
                  onChange={(e) => setFilterEngine(e.target.value)}
                  className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] px-3 py-1.5 text-xs text-slate-200"
                >
                  <option value="all">كل المحركات</option>
                  {ENGINE_META.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.label}
                    </option>
                  ))}
                </select>
                <select
                  value={filterValidation}
                  onChange={(e) => setFilterValidation(e.target.value)}
                  className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] px-3 py-1.5 text-xs text-slate-200"
                >
                  <option value="all">كل حالات التحقق</option>
                  {VALIDATION_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-3">
                {filteredFindings.length === 0 ? (
                  <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] py-10 text-center text-xs text-slate-500">
                    لا توجد نتائج مطابقة للتصفية الحالية.
                  </div>
                ) : (
                  filteredFindings.map((f) => {
                    const iconId =
                      ENGINE_META.find((m) => m.id === f.sourceEngine)?.iconId ?? "core";
                    return (
                      <div
                        key={f.id}
                        className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-3 text-xs"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="flex items-start gap-3 min-w-0">
                            <ToolIcon id={iconId} size="sm" />
                            <div className="min-w-0 space-y-0.5">
                              <div className="font-bold text-white flex flex-wrap items-center gap-2">
                                <span>{f.title}</span>
                                {f.isAiInference && (
                                  <span className="text-[10px] font-mono text-amber-300" dir="ltr">
                                    [AI HYPOTHESIS]
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] font-mono text-slate-400" dir="ltr">
                                {f.severity.toUpperCase()} · {f.mergedSources.join(" + ")} ·{" "}
                                {f.target} · {f.cwe ?? "CWE-N/A"} · {f.mitre ?? "MITRE-N/A"} ·{" "}
                                SHA-256: {f.sha256.slice(0, 10)}...
                              </div>
                            </div>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 shrink-0">
                            <select
                              value={f.validationStatus}
                              onChange={(e) =>
                                handleUpdateFinding(f, {
                                  validationStatus: e.target.value as AutonomousValidationStatus,
                                })
                              }
                              className="rounded border border-[#1f2b3c] bg-[#070b11] px-2 py-1 text-[11px] text-white"
                            >
                              {VALIDATION_OPTIONS.map((o) => (
                                <option key={o.value} value={o.value}>
                                  {o.label}
                                </option>
                              ))}
                            </select>
                            <select
                              value={f.retestStatus}
                              onChange={(e) =>
                                handleUpdateFinding(f, {
                                  retestStatus: e.target.value as RetestStatus,
                                })
                              }
                              className="rounded border border-[#1f2b3c] bg-[#070b11] px-2 py-1 text-[11px] text-cyan-200"
                            >
                              {RETEST_OPTIONS.map((o) => (
                                <option key={o.value} value={o.value}>
                                  {o.label}
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>
                        <div className="text-slate-300 leading-relaxed">
                          <span className="text-slate-500">الدليل ({f.timestamp.slice(0, 19).replace("T", " ")}): </span>
                          {f.evidence}
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                          <div className="text-[11px] text-slate-400">
                            <strong className="text-slate-200">خطة الإصلاح:</strong> {f.remediation}
                          </div>
                          <input
                            value={f.reviewerNote}
                            onChange={(e) =>
                              handleUpdateFinding(f, { reviewerNote: e.target.value })
                            }
                            placeholder="ملاحظة الدليل البشري (إلزامية لتأكيد أي فرضية AI)..."
                            className="rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-1.5 text-[11px] text-white focus:outline-none focus:border-cyan-500/60"
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* Asset Inventory */}
          {subTab === "assets" && (
            <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] overflow-x-auto">
              <table className="w-full text-right text-xs">
                <thead className="bg-[#070b11] text-slate-400 border-b border-[#1f2b3c]">
                  <tr>
                    <th className="px-4 py-3 font-semibold">الأصل</th>
                    <th className="px-4 py-3 font-semibold">النوع</th>
                    <th className="px-4 py-3 font-semibold">المصدر</th>
                    <th className="px-4 py-3 font-semibold">التفاصيل</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2b3c]/70">
                  {activeRun.assetsDiscovered.map((a, i) => (
                    <tr key={`${a.value}-${i}`} className="hover:bg-white/[0.02]">
                      <td className="px-4 py-2.5 font-mono text-cyan-300" dir="ltr">
                        {a.value}
                      </td>
                      <td className="px-4 py-2.5 text-slate-300 font-mono" dir="ltr">
                        {a.kind}
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">{a.source}</td>
                      <td className="px-4 py-2.5 text-slate-400">{a.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* 6: CONQUER MASTER REPORT */}
          {subTab === "report" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      onUpdateRun(activeRun.id, (r) => ({ ...r, reportLanguage: "ar" }))
                    }
                    className={`px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer ${
                      activeRun.reportLanguage === "ar"
                        ? "bg-red-600 text-white"
                        : "border border-[#1f2b3c] text-slate-300"
                    }`}
                  >
                    العربية
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onUpdateRun(activeRun.id, (r) => ({ ...r, reportLanguage: "en" }))
                    }
                    className={`px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer ${
                      activeRun.reportLanguage === "en"
                        ? "bg-red-600 text-white"
                        : "border border-[#1f2b3c] text-slate-300"
                    }`}
                  >
                    English
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    type="button"
                    onClick={() =>
                      downloadBlob(
                        buildMasterReportHtml(activeRun, activeRun.reportLanguage),
                        `conquer-master-report-${activeRun.reportLanguage}-${activeRun.id}.html`,
                        "text/html;charset=utf-8"
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/50 bg-cyan-950/30 hover:bg-cyan-950/60 text-cyan-200 font-semibold cursor-pointer"
                  >
                    <FileCode2 className="w-3.5 h-3.5" />
                    <span>تصدير HTML</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadBlob(
                        buildMasterReportJson(activeRun),
                        `conquer-master-report-${activeRun.id}.json`,
                        "application/json;charset=utf-8"
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-slate-200 font-semibold cursor-pointer"
                  >
                    <FileJson className="w-3.5 h-3.5 text-cyan-400" />
                    <span>تصدير JSON</span>
                  </button>
                  <button
                    type="button"
                    onClick={handlePrintPdf}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold cursor-pointer"
                  >
                    <Printer className="w-3.5 h-3.5" />
                    <span>طباعة / PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadBlob(
                        reportMarkdown,
                        `conquer-master-report-${activeRun.reportLanguage}-${activeRun.id}.md`,
                        "text/markdown;charset=utf-8"
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-slate-500 text-slate-300 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>MD</span>
                  </button>
                  {onSendReportToChat && (
                    <button
                      type="button"
                      onClick={() =>
                        onSendReportToChat(
                          reportMarkdown,
                          `CONQUER MASTER REPORT (${activeRun.target})`
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-950/20 hover:bg-emerald-950/40 text-emerald-200 cursor-pointer"
                    >
                      <MessageSquare className="w-3.5 h-3.5" />
                      <span>مناقشة في المحادثة</span>
                    </button>
                  )}
                </div>
              </div>

              <div
                className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5"
                dir={activeRun.reportLanguage === "ar" ? "rtl" : "ltr"}
              >
                <MarkdownViewer markdown={reportMarkdown} />
              </div>
            </div>
          )}
        </section>
      ) : (
        <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] py-12 px-4 text-center space-y-2">
          <CheckCircle2 className="w-8 h-8 text-cyan-400/70 mx-auto" />
          <div className="text-sm font-semibold text-white">
            لا توجد مهام تقييم تلقائي مسجلة بعد
          </div>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            أدخل رابطاً أو دومين أو عنوان IP في الأعلى، أكد التصريح الكتابي، ثم اضغط تشغيل المهمة الموحدة لتجميع نتائج المحركات الستة وإصدار التقرير النهائي.
          </p>
        </div>
      )}

      {/* Live Execution Truth Monitor Popup Modal */}
      {truthModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
          role="dialog"
          aria-modal="true"
          aria-label="شاشة التحقق الحي من مصدر التنفيذ"
        >
          <div className="w-full max-w-2xl rounded-2xl border border-[#1f2b3c] bg-[#0a0f18] shadow-2xl overflow-hidden flex flex-col max-h-[88vh]">
            <div className="flex items-center justify-between gap-3 px-5 py-3.5 border-b border-[#1f2b3c] bg-[#0d131d]">
              <div className="flex items-center gap-2.5">
                <Activity className={`w-4 h-4 ${running ? "text-cyan-400 animate-pulse" : "text-emerald-400"}`} />
                <div>
                  <h2 className="text-sm font-bold text-white">
                    شاشة التحقق الحي من التنفيذ (بدون تزييف)
                  </h2>
                  <div className="text-[11px] text-slate-400 font-mono" dir="ltr">
                    {running ? target.trim() || "target" : activeRun?.target ?? target.trim()}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setTruthModalOpen(false)}
                aria-label="إغلاق النافذة"
                className="p-1.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              {running ? (
                <div className="py-10 flex flex-col items-center justify-center text-center space-y-3">
                  <Loader2 className="w-8 h-8 text-cyan-400 animate-spin" />
                  <div className="text-sm font-bold text-white">
                    جاري تشغيل المحركات والتحقق من مصدر كل نتيجة...
                  </div>
                  <p className="text-xs text-slate-400 max-w-md leading-relaxed">
                    {externalCheckApproved && isExternalUrlTarget
                      ? "يتم الآن تنفيذ اتصال HTTP سلبي فعلي لفحص ترويسات الأمان على الرابط العام، إلى جانب قراءة الأدلة المستوردة داخل المنصة."
                      : "يتم الآن تحليل البيانات والأدلة المستوردة محلياً داخل المنصة فقط (بدون أي اتصال خارجي أو تشغيل أدوات CLI)."}
                  </p>
                </div>
              ) : activeRun ? (
                <>
                  {/* Transparent Summary Counters */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 p-3">
                      <div className="text-[10px] text-emerald-300 font-mono" dir="ltr">LIVE HTTP PASSIVE</div>
                      <div className="text-lg font-bold text-white font-mono">
                        {activeRun.externalCheckApproved
                          ? activeRun.engines.some((e) => e.engineId === "web" && e.status === "completed")
                            ? "1"
                            : "0"
                          : "0"}
                      </div>
                      <div className="text-[10px] text-slate-300">اتصال فعلي لترويسات الويب</div>
                    </div>
                    <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3">
                      <div className="text-[10px] text-amber-300 font-mono" dir="ltr">LOCAL IMPORTED DATA</div>
                      <div className="text-lg font-bold text-white font-mono">
                        {activeRun.engines.filter((e) => e.status !== "skipped" && !(e.engineId === "web" && activeRun.externalCheckApproved)).length}
                      </div>
                      <div className="text-[10px] text-slate-300">تحليل بيانات مستوردة حقيقية</div>
                    </div>
                    <div className="rounded-lg border border-red-500/35 bg-red-950/20 p-3">
                      <div className="text-[10px] text-red-300 font-mono" dir="ltr">KALI CLI EXECUTED</div>
                      <div className="text-lg font-bold text-white font-mono">0</div>
                      <div className="text-[10px] text-slate-300">غير مشغّلة من المتصفح السحابي</div>
                    </div>
                  </div>

                  {/* Per-Engine Truth Rows */}
                  <div className="rounded-xl border border-[#1f2b3c] bg-[#070b11] divide-y divide-[#1f2b3c]/70">
                    {activeRun.engines.map((eng) => {
                      const isLiveWeb = eng.engineId === "web" && activeRun.externalCheckApproved;
                      const badge =
                        eng.status === "skipped"
                          ? { label: "متخطى", cls: "text-slate-400" }
                          : isLiveWeb && eng.status === "completed"
                          ? { label: "اتصال HTTP حي فعلي", cls: "text-emerald-400" }
                          : isLiveWeb
                          ? { label: "فشل/حُجب الاتصال الخارجي", cls: "text-red-400" }
                          : { label: "قراءة بيانات مستوردة (بدون CLI)", cls: "text-amber-300" };

                      return (
                        <div key={eng.engineId} className="p-3 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-bold text-white">
                              {eng.labelAr}{" "}
                              <span className="font-mono text-[10px] text-slate-500" dir="ltr">
                                ({eng.engineId} · {eng.durationMs}ms · {eng.evidenceCount} evidence)
                              </span>
                            </span>
                            <span className={`font-semibold text-[11px] ${badge.cls}`}>
                              {badge.label}
                            </span>
                          </div>
                          <div className="text-[11px] text-slate-300 leading-relaxed">{eng.summary}</div>
                          {eng.reason && (
                            <div className="text-[10px] text-amber-300/90">{eng.reason}</div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {/* Brutal Honesty Kali CLI Strip */}
                  <div className="rounded-lg border border-slate-700 bg-[#0d131d] p-3 text-[11px] text-slate-300 leading-relaxed flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span>
                      <strong>توضيح شفاف:</strong> أدوات <span className="font-mono text-cyan-300" dir="ltr">nmap / nuclei / sqlmap / msfconsole / hydra / ffuf</span> لا تُشغَّل مباشرة من داخل معاينة المتصفح السحابية. لفحصها الفعلي، شغّلها على جهاز <strong>Kali Linux</strong> واستورد ملفات تقاريرها داخل المنصة أو مجلد <span className="font-mono text-emerald-300" dir="ltr">.conquer-inbox/</span>.
                    </span>
                  </div>
                </>
              ) : (
                <div className="py-8 text-center text-slate-400">
                  اضغط تشغيل المهمة لعرض مصدر تنفيذ كل محرك هنا.
                </div>
              )}
            </div>

            <div className="px-5 py-3 border-t border-[#1f2b3c] bg-[#0d131d] flex items-center justify-end gap-2">
              {!running && activeRun && (
                <button
                  type="button"
                  onClick={() => {
                    setSubTab("report");
                    setTruthModalOpen(false);
                  }}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold cursor-pointer"
                >
                  عرض التقرير النهائي
                </button>
              )}
              <button
                type="button"
                onClick={() => setTruthModalOpen(false)}
                className="px-4 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-slate-500 text-xs text-slate-200 cursor-pointer"
              >
                إغلاق
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
