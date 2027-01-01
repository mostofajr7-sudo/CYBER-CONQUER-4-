import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  GitBranch,
  Loader2,
  Send,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  CorrelationEdge,
  CustodyItem,
  NmapHostRecord,
  OrchestratorTrace,
  ParsedYamlScope,
  ThreatAnalysisRecord,
} from "../types/conquer";
import { CONQUER_V4_INFO } from "../types/conquer";
import type { AssetNode, ExplorationNode, HttpEvidence } from "../types/artex";
import type {
  ChatProfileId,
  ChatSessionRecord,
  WorkflowRunRecord,
} from "../types/chat";
import type {
  EngagementRecord,
  QueueTask,
  ValidatedFinding,
  VulnRecord,
  WatchlistItem,
} from "../types/expansion";
import type { ModelUsageEntry, ProviderPolicy } from "../types/models";
import { evaluateIndependentScope } from "../utils/securityGuards";
import { CapabilityMatrix76View } from "./CapabilityMatrix76View";
import { ConquerFrontFace, type FrontFaceDestination } from "./ConquerFrontFace";
import { ConquerLiveChatView } from "./ConquerLiveChatView";
import { NeuralCore3D, type NeuralNodeInfo } from "./NeuralCore3D";
import { OperationsHubView } from "./OperationsHubView";
import { WorkflowAutomationView } from "./WorkflowAutomationView";

export type CommandSubTab =
  | "face"
  | "core"
  | "chat"
  | "ops"
  | "workflow"
  | "orchestrator"
  | "correlation"
  | "matrix";

interface CommandCenterViewProps {
  emergencyStop: boolean;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  nmapHosts: NmapHostRecord[];
  codeReviews: CodeReviewRecord[];
  threats: ThreatAnalysisRecord[];
  custodyItems: CustodyItem[];
  auditLogs: AuditLogEntry[];
  parsedScope: ParsedYamlScope;
  traces: OrchestratorTrace[];
  engagements: EngagementRecord[];
  activeEngagementId: string;
  onSelectEngagement: (id: string) => void;
  onAddEngagement: (rec: EngagementRecord) => void;
  tasks: QueueTask[];
  onAddTask: (task: QueueTask) => void;
  onUpdateTaskStatus: (id: string, status: QueueTask["status"]) => void;
  onDeleteTask: (id: string) => void;
  findings: ValidatedFinding[];
  reportsCount: number;
  onAddTrace: (trace: OrchestratorTrace) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  onNavigateSection: (section: NeuralNodeInfo["targetSection"]) => void;
  // Sub-tab deep link (e.g. Report-to-Chat)
  requestedSubTab?: CommandSubTab | null;
  onConsumeRequestedSubTab?: () => void;
  // Live Chat props
  chatSessions: ChatSessionRecord[];
  activeChatSessionId: string;
  onSelectChatSession: (id: string) => void;
  onCreateChatSession: (profile?: ChatProfileId, initialPrompt?: string) => void;
  onDeleteChatSession: (id: string) => void;
  onUpdateChatSession: (
    id: string,
    updater: (s: ChatSessionRecord) => ChatSessionRecord
  ) => void;
  pendingChatPrompt: { text: string; profile?: ChatProfileId } | null;
  onConsumePendingChatPrompt: () => void;
  cachedVulns: VulnRecord[];
  watchlist: WatchlistItem[];
  lastVulnSyncAt: string | null;
  // Workflow props
  workflowRuns: WorkflowRunRecord[];
  onAddWorkflowRun: (run: WorkflowRunRecord) => void;
  onUpdateWorkflowRun: (id: string, run: WorkflowRunRecord) => void;
  providerPolicies?: ProviderPolicy[];
  onRecordUsage?: (entry: ModelUsageEntry) => void;
  onFrontFaceNavigate?: (dest: FrontFaceDestination) => void;
  onOpenTerminal?: () => void;
  pentestFindingsCount?: number;
}

export function CommandCenterView({
  emergencyStop,
  assets,
  explorations,
  evidences,
  nmapHosts,
  codeReviews,
  threats,
  custodyItems,
  auditLogs,
  parsedScope,
  traces,
  engagements,
  activeEngagementId,
  onSelectEngagement,
  onAddEngagement,
  tasks,
  onAddTask,
  onUpdateTaskStatus,
  onDeleteTask,
  findings,
  reportsCount,
  onAddTrace,
  onLogAudit,
  onNavigateSection,
  requestedSubTab,
  onConsumeRequestedSubTab,
  chatSessions,
  activeChatSessionId,
  onSelectChatSession,
  onCreateChatSession,
  onDeleteChatSession,
  onUpdateChatSession,
  pendingChatPrompt,
  onConsumePendingChatPrompt,
  cachedVulns,
  watchlist,
  lastVulnSyncAt,
  workflowRuns,
  onAddWorkflowRun,
  onUpdateWorkflowRun,
  providerPolicies = [],
  onRecordUsage,
  onFrontFaceNavigate,
  onOpenTerminal,
  pentestFindingsCount = 0,
}: CommandCenterViewProps) {
  const [subTab, setSubTab] = useState<CommandSubTab>("face");

  useEffect(() => {
    if (requestedSubTab) {
      setSubTab(requestedSubTab);
      onConsumeRequestedSubTab?.();
    }
  }, [requestedSubTab, onConsumeRequestedSubTab]);
  const [taskInput, setTaskInput] = useState(
    "راجع خدمة Nginx الظاهرة على 192.168.10.10 وتحقق من رؤوس HTTP قبل إصدار التقرير."
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Deterministic Evidence Correlation Engine (no LLM hallucination)
  const correlations = useMemo<CorrelationEdge[]>(() => {
    const map = new Map<string, CorrelationEdge>();

    const ensureBucket = (key: string) => {
      const normalized = key.trim().toLowerCase();
      if (!normalized) return null;
      if (!map.has(normalized)) {
        map.set(normalized, {
          id: `cor-${normalized}`,
          assetKey: key.trim(),
          sources: [],
          relationNote: "",
          contradictionFlag: false,
          caveat:
            "الترابط الزمني أو تطابق الأصل لا يُعد إثباتاً نهائياً لوجود ثغرة دون تحقق مستقل.",
        });
      }
      return map.get(normalized)!;
    };

    assets.forEach((a) => {
      const b = ensureBucket(a.value);
      b?.sources.push({
        engine: "ARTEX Asset",
        label: a.inScope ? "داخل النطاق" : "خارج النطاق (محظور)",
        severity: a.inScope ? "info" : "high",
        refId: a.id,
      });
    });

    nmapHosts.forEach((h) => {
      const b = ensureBucket(h.ip);
      b?.sources.push({
        engine: "Nmap Parser",
        label: `${h.ports.length} منفذ مكتشف · أعلى خطر: ${h.highestRisk}`,
        severity: h.highestRisk,
        refId: h.id,
      });
    });

    evidences.forEach((ev) => {
      const asset = assets.find((a) => a.id === ev.assetId);
      const key = asset?.value ?? ev.title;
      const b = ensureBucket(key);
      b?.sources.push({
        engine: "HTTP Analyzer",
        label: `${ev.title} (${ev.severity})`,
        severity: ev.severity,
        refId: ev.id,
      });
    });

    threats.forEach((th) => {
      const ipMatch = th.iocs.find((i) => i.type === "ip" || i.type === "domain");
      const b = ensureBucket(ipMatch?.value ?? th.title);
      b?.sources.push({
        engine: "Threat Lab",
        label: `${th.classification} (${th.confidence})`,
        severity: th.severity,
        refId: th.id,
      });
    });

    codeReviews.forEach((cr) => {
      const b = ensureBucket(cr.title);
      b?.sources.push({
        engine: "Code Intel",
        label: `${cr.language} · ${cr.findings.length} ملاحظة`,
        severity: cr.findings.some((f) => f.severity === "high" || f.severity === "critical")
          ? "high"
          : cr.findings.length > 0
          ? "medium"
          : "info",
        refId: cr.id,
      });
    });

    return Array.from(map.values()).map((edge) => {
      const hasHigh = edge.sources.some(
        (s) => s.severity === "high" || s.severity === "critical"
      );
      const hasInfoOnly = edge.sources.some((s) => s.severity === "info");
      const blockedAsset = edge.sources.some((s) =>
        s.label.includes("خارج النطاق")
      );
      const hasNmapOrHttp = edge.sources.some(
        (s) => s.engine === "Nmap Parser" || s.engine === "HTTP Analyzer"
      );
      const contradictionFlag = blockedAsset && hasNmapOrHttp;

      return {
        ...edge,
        contradictionFlag,
        relationNote: contradictionFlag
          ? "تنبيه تعارض: الأصل مصنف خارج النطاق لكن توجد له مخرجات فحص أو أدلة مسجلة."
          : edge.sources.length > 1
          ? `تم ربط ${edge.sources.length} مصادر أدلة حول نفس الأصل${
              hasHigh && hasInfoOnly ? " مع تباين في مستوى الشدة." : "."
            }`
          : "مصدر دليل واحد حالياً — يتطلب تقاطعاً إضافياً لتقوية الثقة.",
      };
    });
  }, [assets, nmapHosts, evidences, threats, codeReviews]);

  const handleOrchestrate = async () => {
    if (emergencyStop || !taskInput.trim() || loading) return;
    setLoading(true);
    setError(null);

    // ALWAYS run independent deterministic Scope Checker FIRST
    const scopeRes = evaluateIndependentScope(taskInput, parsedScope);
    onLogAudit({
      actor: "scope_checker",
      action: "orchestrator_precheck",
      decision: scopeRes.decision,
      target: scopeRes.extractedTargets.join(", ") || "بدون هدف صريح",
      detail: scopeRes.reason,
      source: "CommandCenterView",
    });

    try {
      const res = await fetch("/api/conquer/orchestrate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          prompt: taskInput,
          contextSummary: `Assets=${assets.length}, Explorations=${explorations.length}, NmapHosts=${nmapHosts.length}, CodeReviews=${codeReviews.length}, Threats=${threats.length}, ScopeCheck=${scopeRes.allowed ? "ALLOW" : "DENY"}`,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        intent?: string;
        targetEngine?: string;
        secondaryEngines?: string[];
        reasoning?: string;
        nextStep?: string;
        requiresHumanApproval?: boolean;
      };
      if (!res.ok) throw new Error(data.error ?? "تعذر تشغيل منسّق الذكاء.");

      const trace: OrchestratorTrace = {
        id: `trc-${Date.now()}`,
        prompt: taskInput.trim(),
        intent: data.intent ?? "تحليل أمني عام",
        targetEngine: data.targetEngine ?? "Network Intelligence",
        secondaryEngines: Array.isArray(data.secondaryEngines)
          ? data.secondaryEngines
          : [],
        scopeAllowed: scopeRes.allowed,
        scopeReason: scopeRes.reason,
        reasoning: data.reasoning ?? "",
        nextStep: data.nextStep ?? "",
        requiresHumanApproval:
          !scopeRes.allowed || Boolean(data.requiresHumanApproval),
        timestamp: new Date().toISOString(),
      };
      onAddTrace(trace);
      onLogAudit({
        actor: "orchestrator",
        action: "route_intent",
        decision: scopeRes.allowed ? "allow" : "warn",
        target: trace.targetEngine,
        detail: `${trace.intent} (${scopeRes.allowed ? "ضمن النطاق" : "موقوف بقاعدة النطاق"})`,
        source: "IntelligenceOrchestrator",
      });
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "خطأ في الاتصال بمنسّق الذكاء."
      );
    } finally {
      setLoading(false);
    }
  };

  const subTabs: Array<{ id: CommandSubTab; label: string }> = [
    { id: "face", label: "الواجهة الرئيسية" },
    { id: "core", label: "النواة العصبية 3D" },
    { id: "chat", label: "المحادثة الحية" },
    { id: "ops", label: "التشغيل والصحة" },
    { id: "workflow", label: "سير العمل" },
    { id: "orchestrator", label: "منسّق الذكاء" },
    { id: "correlation", label: "رابط الأدلة" },
    { id: "matrix", label: "المصفوفة (143)" },
  ];

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-[#232834] pb-5">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.22em] text-red-500" dir="ltr">
            {CONQUER_V4_INFO.slogan}
          </div>
          <h1 className="text-2xl font-bold text-white">
            مركز قيادة CYBER CONQUER 4 × ARTEX
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            منظومة تحليل أمني دفاعي موحدة · قائمة على الأدلة · محدودة النطاق ·
            تجمع النواة التفاعلية ومحركات الشبكة والكود والجنائيات وحزمة التشغيل
            المحلية. المعاينة الحية تستخدم خادم الذكاء الاصطناعي، بينما تستهدف
            الحزمة القابلة للتنزيل نموذج <span className="font-mono text-slate-300" dir="ltr">Ollama conquer4-v4</span>.
          </p>
        </div>

        {/* Clean single-line sub-navigation */}
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0A0C10] border border-[#232834] w-fit">
          {subTabs.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                subTab === t.id
                  ? "bg-red-600/20 text-red-300 border border-red-500/40"
                  : "text-slate-400 hover:text-slate-100 border border-transparent"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </section>

      {subTab === "face" && (
        <ConquerFrontFace
          onNavigate={(dest) => {
            if (dest.type === "command_sub") {
              setSubTab(dest.sub);
              return;
            }
            onFrontFaceNavigate?.(dest);
          }}
          onOpenTerminal={onOpenTerminal}
          stats={{
            assets: assets.length,
            nmapHosts: nmapHosts.length,
            codeReviews: codeReviews.length,
            httpEvidences: evidences.length,
            threats: threats.length,
            custodyItems: custodyItems.length,
            auditLogs: auditLogs.length,
            kevCount: cachedVulns.length,
            reportsCount,
            findings: findings.length,
            pentestFindings: pentestFindingsCount,
            capabilities: 143,
          }}
        />
      )}

      {subTab === "core" && (
        <div className="space-y-6">
          <NeuralCore3D
            onNavigateSection={onNavigateSection}
            stats={{
              assets: assets.length,
              nmapHosts: nmapHosts.length,
              codeReviews: codeReviews.length,
              custodyItems: custodyItems.length,
              auditEntries: auditLogs.length,
            }}
          />

          {/* Compact Operational KPIs (hairline grid, tabular-nums, zero pills) */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            {[
              {
                label: "الأصول المسجلة",
                value: assets.length,
                detail: `${assets.filter((a) => a.inScope).length} داخل النطاق`,
              },
              {
                label: "مضيفات Nmap",
                value: nmapHosts.length,
                detail: `${nmapHosts.reduce((acc, h) => acc + h.ports.length, 0)} منفذ`,
              },
              {
                label: "مراجعات الكود",
                value: codeReviews.length,
                detail: "13 لغة مدعومة",
              },
              {
                label: "عناصر الحيازة SHA-256",
                value: custodyItems.length,
                detail: "تحقق Web Crypto",
              },
              {
                label: "سجلات التدقيق",
                value: auditLogs.length,
                detail: `${auditLogs.filter((l) => l.decision === "deny").length} قرار حظر`,
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="rounded-xl border border-[#232834] bg-[#0C0E13] p-4"
              >
                <div className="text-[11px] text-slate-400">{kpi.label}</div>
                <div className="text-2xl font-bold text-white font-mono tabular-nums mt-1">
                  {kpi.value}
                </div>
                <div className="text-[11px] text-slate-500 mt-1">
                  {kpi.detail}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {subTab === "orchestrator" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-red-500" />
              <h2 className="text-sm font-semibold text-white">
                منسّق الذكاء (Intelligence Orchestrator)
              </h2>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              يمر كل طلب أولاً عبر فاحص النطاق المستقل (YAML Scope Checker) قبل
              تصنيف النية وتحديد المحرك المختص، مع تسجيل القرار تلقائياً في سجل
              التدقيق.
            </p>
            <textarea
              value={taskInput}
              onChange={(e) => setTaskInput(e.target.value)}
              rows={5}
              className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 text-xs text-slate-100 leading-relaxed focus:outline-none focus:border-red-500/60"
              placeholder="اكتب طلب التحليل الدفاعي مع ذكر الأصل المستهدف..."
            />
            {error && (
              <div className="text-xs text-red-400 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
            <button
              type="button"
              onClick={handleOrchestrate}
              disabled={loading}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer transition-colors"
            >
              {loading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Send className="w-3.5 h-3.5" />
              )}
              <span>
                {loading
                  ? "جاري الفحص وتوجيه الطلب..."
                  : "فحص النطاق وتوجيه الطلب"}
              </span>
            </button>
          </section>

          <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white border-b border-[#232834] pb-3">
              سجل قرارات التوجيه ({traces.length})
            </h2>
            {traces.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">
                لم يتم إرسال طلبات توجيه بعد. ابدأ بطلب من القائمة الجانبية.
              </div>
            ) : (
              <div className="space-y-3 max-h-[460px] overflow-y-auto">
                {traces.map((tr) => (
                  <div
                    key={tr.id}
                    className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-white">
                        {tr.intent}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 font-mono text-[11px] ${
                          tr.scopeAllowed ? "text-emerald-400" : "text-red-400"
                        }`}
                      >
                        {tr.scopeAllowed ? (
                          <ShieldCheck className="w-3.5 h-3.5" />
                        ) : (
                          <ShieldAlert className="w-3.5 h-3.5" />
                        )}
                        {tr.scopeAllowed ? "ALLOW" : "DENY"}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      المحرك الرئيسي:{" "}
                      <span className="text-red-300 font-mono" dir="ltr">
                        {tr.targetEngine}
                      </span>
                      {tr.secondaryEngines.length > 0 && (
                        <>
                          {" "}
                          · ثانوي:{" "}
                          <span className="text-slate-300 font-mono" dir="ltr">
                            {tr.secondaryEngines.join(", ")}
                          </span>
                        </>
                      )}
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {tr.reasoning}
                    </p>
                    <div className="pt-2 border-t border-[#232834] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span>الخطوة التالية: {tr.nextStep}</span>
                      <span
                        className={
                          tr.requiresHumanApproval
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }
                      >
                        {tr.requiresHumanApproval
                          ? "يتطلب اعتماداً بشرياً"
                          : "قراءة دفاعية آمنة"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {subTab === "correlation" && (
        <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232834] pb-3">
            <div className="flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-red-500" />
              <h2 className="text-sm font-semibold text-white">
                رابط الأدلة عبر المحركات (Evidence Correlation Engine)
              </h2>
            </div>
            <span className="text-[11px] text-slate-400">
              {correlations.length} أصل مترابط · الارتباط لا يعني السببية تلقائياً
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-right border-collapse">
              <thead>
                <tr className="border-b border-[#232834] text-slate-400">
                  <th className="py-2.5 px-3 font-medium">الأصل / المعرّف</th>
                  <th className="py-2.5 px-3 font-medium">المحركات المرتبطة</th>
                  <th className="py-2.5 px-3 font-medium">التقييم الحتمي</th>
                  <th className="py-2.5 px-3 font-medium">الحالة</th>
                </tr>
              </thead>
              <tbody>
                {correlations.map((cor) => (
                  <tr
                    key={cor.id}
                    className="border-b border-[#232834]/70 hover:bg-white/[0.02]"
                  >
                    <td className="py-3 px-3 font-mono text-white" dir="ltr">
                      {cor.assetKey}
                    </td>
                    <td className="py-3 px-3 text-slate-300 space-y-1">
                      {cor.sources.map((s) => (
                        <div key={`${s.engine}-${s.refId}`} className="text-[11px]">
                          <span className="text-red-400 font-mono" dir="ltr">
                            {s.engine}
                          </span>{" "}
                          · {s.label}
                        </div>
                      ))}
                    </td>
                    <td className="py-3 px-3 text-slate-400 max-w-sm leading-relaxed">
                      <div>{cor.relationNote}</div>
                      <div className="text-[10px] text-slate-500 mt-1">
                        {cor.caveat}
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      {cor.contradictionFlag ? (
                        <span className="inline-flex items-center gap-1 text-red-400">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          تعارض نطاق
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          متسق
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {subTab === "ops" && (
        <OperationsHubView
          emergencyStop={emergencyStop}
          engagements={engagements}
          activeEngagementId={activeEngagementId}
          onSelectEngagement={onSelectEngagement}
          onAddEngagement={onAddEngagement}
          tasks={tasks}
          onAddTask={onAddTask}
          onUpdateTaskStatus={onUpdateTaskStatus}
          onDeleteTask={onDeleteTask}
          pipelineStats={{
            scopeValid: parsedScope.parseErrors.length === 0,
            assets: assets.length,
            nmapHosts: nmapHosts.length,
            evidences: evidences.length,
            codeReviews: codeReviews.length,
            findings: findings.length,
            validatedFindings: findings.filter(
              (f) => f.status !== "pending"
            ).length,
            reports: reportsCount,
          }}
        />
      )}

      {subTab === "chat" && (
        <ConquerLiveChatView
          emergencyStop={emergencyStop}
          sessions={chatSessions}
          activeSessionId={activeChatSessionId}
          onSelectSession={onSelectChatSession}
          onCreateSession={onCreateChatSession}
          onDeleteSession={onDeleteChatSession}
          onUpdateSession={onUpdateChatSession}
          pendingChatPrompt={pendingChatPrompt}
          onConsumePendingPrompt={onConsumePendingChatPrompt}
          assets={assets}
          nmapHosts={nmapHosts}
          evidences={evidences}
          codeReviews={codeReviews}
          findings={findings}
          cachedVulns={cachedVulns}
          watchlist={watchlist}
          lastVulnSyncAt={lastVulnSyncAt}
          onCreateTaskFromChat={onAddTask}
          onLogAudit={onLogAudit}
          providerPolicies={providerPolicies}
          onRecordUsage={onRecordUsage}
        />
      )}

      {subTab === "workflow" && (
        <WorkflowAutomationView
          emergencyStop={emergencyStop}
          parsedScope={parsedScope}
          runs={workflowRuns}
          onAddRun={onAddWorkflowRun}
          onUpdateRun={onUpdateWorkflowRun}
          onLogAudit={onLogAudit}
          counts={{
            assets: assets.length,
            nmapHosts: nmapHosts.length,
            evidences: evidences.length,
            codeReviews: codeReviews.length,
            findings: findings.length,
            kevCount: cachedVulns.length,
          }}
        />
      )}

      {subTab === "matrix" && <CapabilityMatrix76View />}
    </div>
  );
}
