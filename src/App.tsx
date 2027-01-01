import { useEffect, useMemo, useRef, useState } from "react";
import {
  Bell,
  BookOpen,
  Box,
  BrainCircuit,
  CheckCheck,
  Cpu,
  Database,
  Download,
  FileText,
  Grid3x3,
  HardDrive,
  LayoutDashboard,
  Network,
  OctagonX,
  PanelRightClose,
  PanelRightOpen,
  ShieldAlert,
  ShieldCheck,
  Target,
  Terminal,
  Trash2,
  Workflow,
  X,
} from "lucide-react";
import { AutonomousWorkflowView } from "./components/AutonomousWorkflowView";
import { BootstrapAndScopeView } from "./components/BootstrapAndScopeView";
import { KaliAgentsConsoleView } from "./components/KaliAgentsConsoleView";
import { GuardrailBrakesView } from "./components/GuardrailBrakesView";
import { IntelligenceStudioView } from "./components/IntelligenceStudioView";
import { BrainCenterView } from "./components/BrainCenterView";
import { CommandCenterView, type CommandSubTab } from "./components/CommandCenterView";
import { MostafaControlView } from "./components/MostafaControlView";
import { KnowledgeRagView } from "./components/KnowledgeRagView";
import { ContainerCenterView } from "./components/ContainerCenterView";
import type { FrontFaceDestination } from "./components/ConquerFrontFace";
import { ConquerTerminalDrawer } from "./components/ConquerTerminalDrawer";
import { PentestManagerView } from "./components/PentestManagerView";
import { ToolIcon, type ToolIconId } from "./components/ToolIcons";
import { NetworkScopeView } from "./components/NetworkScopeView";
import { CodeReviewView } from "./components/CodeReviewView";
import { EvidenceAnalyzerView } from "./components/EvidenceAnalyzerView";
import { ThreatLabView } from "./components/ThreatLabView";
import { ForensicsLogsView } from "./components/ForensicsLogsView";
import { VulnerabilityIntelView } from "./components/VulnerabilityIntelView";
import { FindingValidationView } from "./components/FindingValidationView";
import { KnowledgeBaseView } from "./components/KnowledgeBaseView";
import { EvidenceVaultView } from "./components/EvidenceVaultView";
import { ReportsView } from "./components/ReportsView";
import { AuditLogView } from "./components/AuditLogView";
import { LocalModelHubView } from "./components/LocalModelHubView";
import { ToolsAndModelsView } from "./components/ToolsAndModelsView";
import { ArtexKitView } from "./components/ArtexKitView";
import { SetupGuideView } from "./components/SetupGuideView";
import { LiveAssistantView } from "./components/LiveAssistantView";
import { CommandLibraryView } from "./components/CommandLibraryView";
import {
  DEFAULT_SCOPE_YAML,
  SAMPLE_NMAP_LAB,
} from "./data/conquerKnowledge";
import type { AuthMode, InstallMethod, ShellType } from "./data/kaliSetupData";
import {
  createDefaultWorkspace,
  evaluateScopeGuardrail,
  type ArtexWorkspaceState,
  type AssessmentReport,
  type AssetNode,
  type ExplorationNode,
  type HttpEvidence,
} from "./types/artex";
import {
  CONQUER_V4_INFO,
  type AuditLogEntry,
  type CodeReviewRecord,
  type CustodyItem,
  type NmapHostRecord,
  type OrchestratorTrace,
  type ThreatAnalysisRecord,
} from "./types/conquer";
import type {
  AppNotification,
  ChatProfileId,
  ChatSessionRecord,
  WorkflowRunRecord,
} from "./types/chat";
import type {
  EngagementRecord,
  QueueTask,
  SecurityBaseline,
  ValidatedFinding,
  VulnRecord,
  WatchlistItem,
} from "./types/expansion";
import {
  createDefaultProviderPolicies,
  type BrainSelectionId,
  type ModelProviderId,
  type ModelUsageEntry,
  type ProviderPolicy,
} from "./types/models";
import type { AutonomousRunRecord } from "./types/autonomous";
import type {
  PentestAdapterId,
  PentestAssessmentRecord,
  PentestEvidenceRecord,
  PentestFinding,
  ScopeWafProfile,
} from "./types/pentest";
import { parseNmapOutput, parseScopeYaml } from "./utils/securityGuards";

type PrimaryTab = "command" | "control" | "studio" | "ops_console" | "brakes" | "bootstrap" | "rag" | "containers" | "autonomous" | "brains" | "pentest" | "network" | "code" | "knowledge" | "local";
type CodeSubTab = "vulns" | "validate" | "code" | "http" | "threat" | "forensics";
type KnowledgeSubTab = "reports" | "vault" | "kb" | "audit";
type LocalSubTab = "v4" | "tools" | "kit" | "setup" | "assistant" | "library";

const STORAGE_KEY = "cyber_conquer4_workspace_v2";

interface ConquerExtendedState {
  workspace: ArtexWorkspaceState;
  scopeYaml: string;
  nmapHosts: NmapHostRecord[];
  baseline: SecurityBaseline | null;
  codeReviews: CodeReviewRecord[];
  threats: ThreatAnalysisRecord[];
  custodyItems: CustodyItem[];
  auditLogs: AuditLogEntry[];
  traces: OrchestratorTrace[];
  engagements: EngagementRecord[];
  activeEngagementId: string;
  cachedVulns: VulnRecord[];
  lastVulnSyncAt: string | null;
  watchlist: WatchlistItem[];
  findings: ValidatedFinding[];
  tasks: QueueTask[];
  chatSessions: ChatSessionRecord[];
  activeChatSessionId: string;
  workflowRuns: WorkflowRunRecord[];
  notifications: AppNotification[];
  providerPolicies: ProviderPolicy[];
  usageLedger: ModelUsageEntry[];
  pentestAssessments: PentestAssessmentRecord[];
  activePentestAssessmentId: string;
  pentestFindings: PentestFinding[];
  pentestEvidences: PentestEvidenceRecord[];
  scopeWafProfiles: ScopeWafProfile[];
  autonomousRuns: AutonomousRunRecord[];
  activeAutonomousRunId: string;
}

function createInitialChatSession(
  profile: ChatProfileId = "general",
  title = "جلسة قيادة CYBER CONQUER 4",
  selectedBrain: BrainSelectionId = "gemini"
): ChatSessionRecord {
  const now = new Date().toISOString();
  return {
    id: `chat-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    title,
    profile,
    selectedBrain,
    createdAt: now,
    updatedAt: now,
    messages: [],
  };
}

function createInitialState(): ConquerExtendedState {
  const now = new Date().toISOString();
  const defaultEngId = "eng-default-lab";
  const initialChat = createInitialChatSession();
  return {
    workspace: createDefaultWorkspace(),
    scopeYaml: DEFAULT_SCOPE_YAML,
    nmapHosts: parseNmapOutput(SAMPLE_NMAP_LAB),
    baseline: null,
    codeReviews: [],
    threats: [],
    custodyItems: [],
    auditLogs: [
      {
        id: "aud-init-1",
        timestamp: now,
        actor: "system",
        action: "boot_command_center",
        decision: "info",
        target: "CYBER CONQUER 4",
        detail: "تمت تهيئة مركز القيادة ومختبر الشبكة الافتراضي (143 قدرة موثقة).",
        source: "AppBoot",
      },
      {
        id: "aud-init-2",
        timestamp: now,
        actor: "scope_checker",
        action: "load_yaml_policy",
        decision: "allow",
        target: "192.168.10.0/24",
        detail: "تم تفعيل فاحص النطاق المستقل بصيغة YAML بوضع الإغلاق الآمن (Fail-Closed).",
        source: "YamlScopeChecker",
      },
    ],
    traces: [],
    engagements: [
      {
        id: defaultEngId,
        name: "مختبر CYBER CONQUER 4 الداخلي",
        reference: "ENG-2026-01",
        owner: "MOSTOFAJR7",
        scopeSummary: "192.168.10.0/24 · *.lab.internal",
        status: "active",
        createdAt: now,
      },
    ],
    activeEngagementId: defaultEngId,
    cachedVulns: [],
    lastVulnSyncAt: null,
    watchlist: [],
    findings: [],
    tasks: [
      {
        id: "tsk-init-1",
        title: "مراجعة مخرجات Nmap وحفظ خط الأساس",
        engine: "Nmap Parser",
        target: "192.168.10.0/24",
        status: "queued",
        requiresApproval: true,
        createdAt: now,
        note: "",
      },
    ],
    chatSessions: [initialChat],
    activeChatSessionId: initialChat.id,
    workflowRuns: [],
    notifications: [
      {
        id: "ntf-init-1",
        title: "تم تفعيل منظومة CYBER CONQUER 4",
        detail: "143 قدرة موثقة جاهزة مع واجهة كالي لينكس وبوابة تعدد النماذج وControlled Pentest Integration.",
        severity: "info",
        read: false,
        timestamp: now,
      },
    ],
    providerPolicies: createDefaultProviderPolicies(),
    usageLedger: [],
    pentestAssessments: [
      {
        id: "pt-eng-default-01",
        title: "مختبر داخلي مصرح به (افتراضي)",
        referenceCode: "ENG-PT-2026-01",
        targetScope: "192.168.10.0/24",
        owner: "MOSTOFAJR7",
        authorizationRef: "LAB-INTERNAL-DEFAULT",
        authorizedConfirmed: true,
        status: "authorized",
        createdAt: now,
      },
    ],
    activePentestAssessmentId: "pt-eng-default-01",
    pentestFindings: [],
    pentestEvidences: [],
    scopeWafProfiles: [
      {
        id: "scope-prof-default-lab",
        name: "مختبر CYBER CONQUER 4 الداخلي",
        programRef: "LAB-INTERNAL-2027",
        allowedTargets: ["192.168.10.0/24", "*.lab.internal"],
        outOfScope: ["192.168.10.250", "127.0.0.1"],
        rateLimitRps: 2,
        requiredHeaders: [{ name: "X-Conquer-Mode", value: "authorized-lab" }],
        wafNotes: "ملف تعريفي افتراضي آمن — يتطلب موافقة بشرية لأي تحقق ثقيل.",
        requiresApprovalForHeavyChecks: true,
        updatedAt: now,
      },
    ],
    autonomousRuns: [],
    activeAutonomousRunId: "",
  };
}

function loadState(): ConquerExtendedState {
  try {
    const raw =
      localStorage.getItem(STORAGE_KEY) ??
      localStorage.getItem("cyber_conquer4_workspace_v1");
    if (!raw) return createInitialState();
    const parsed = JSON.parse(raw) as Partial<ConquerExtendedState>;
    const base = createInitialState();
    const loadedSessions =
      Array.isArray(parsed.chatSessions) && parsed.chatSessions.length > 0
        ? parsed.chatSessions
        : base.chatSessions;
    const activeChatId =
      typeof parsed.activeChatSessionId === "string" &&
      loadedSessions.some((s) => s.id === parsed.activeChatSessionId)
        ? parsed.activeChatSessionId
        : loadedSessions[0].id;
    return {
      ...base,
      ...parsed,
      workspace: parsed.workspace
        ? { ...base.workspace, ...parsed.workspace }
        : base.workspace,
      nmapHosts: Array.isArray(parsed.nmapHosts)
        ? parsed.nmapHosts
        : base.nmapHosts,
      engagements:
        Array.isArray(parsed.engagements) && parsed.engagements.length > 0
          ? parsed.engagements
          : base.engagements,
      auditLogs: Array.isArray(parsed.auditLogs)
        ? parsed.auditLogs
        : base.auditLogs,
      tasks: Array.isArray(parsed.tasks) ? parsed.tasks : base.tasks,
      cachedVulns: Array.isArray(parsed.cachedVulns) ? parsed.cachedVulns : [],
      watchlist: Array.isArray(parsed.watchlist) ? parsed.watchlist : [],
      findings: Array.isArray(parsed.findings) ? parsed.findings : [],
      codeReviews: Array.isArray(parsed.codeReviews) ? parsed.codeReviews : [],
      threats: Array.isArray(parsed.threats) ? parsed.threats : [],
      custodyItems: Array.isArray(parsed.custodyItems)
        ? parsed.custodyItems
        : [],
      traces: Array.isArray(parsed.traces) ? parsed.traces : [],
      chatSessions: loadedSessions,
      activeChatSessionId: activeChatId,
      workflowRuns: Array.isArray(parsed.workflowRuns)
        ? parsed.workflowRuns
        : [],
      notifications: Array.isArray(parsed.notifications)
        ? parsed.notifications
        : base.notifications,
      providerPolicies:
        Array.isArray(parsed.providerPolicies) &&
        parsed.providerPolicies.length > 0
          ? parsed.providerPolicies
          : base.providerPolicies,
      usageLedger: Array.isArray(parsed.usageLedger)
        ? parsed.usageLedger
        : [],
      pentestAssessments:
        Array.isArray(parsed.pentestAssessments) &&
        parsed.pentestAssessments.length > 0
          ? parsed.pentestAssessments
          : base.pentestAssessments,
      activePentestAssessmentId:
        typeof parsed.activePentestAssessmentId === "string" &&
        Array.isArray(parsed.pentestAssessments) &&
        parsed.pentestAssessments.some(
          (a) => a.id === parsed.activePentestAssessmentId
        )
          ? parsed.activePentestAssessmentId
          : base.activePentestAssessmentId,
      pentestFindings: Array.isArray(parsed.pentestFindings)
        ? parsed.pentestFindings
        : [],
      pentestEvidences: Array.isArray(parsed.pentestEvidences)
        ? parsed.pentestEvidences
        : [],
      scopeWafProfiles:
        Array.isArray(parsed.scopeWafProfiles) && parsed.scopeWafProfiles.length > 0
          ? parsed.scopeWafProfiles
          : base.scopeWafProfiles,
      autonomousRuns: Array.isArray(parsed.autonomousRuns)
        ? parsed.autonomousRuns
        : [],
      activeAutonomousRunId:
        typeof parsed.activeAutonomousRunId === "string"
          ? parsed.activeAutonomousRunId
          : "",
    };
  } catch {
    return createInitialState();
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<PrimaryTab>("command");
  const [codeSubTab, setCodeSubTab] = useState<CodeSubTab>("vulns");
  const [knowledgeSubTab, setKnowledgeSubTab] =
    useState<KnowledgeSubTab>("reports");
  const [localSubTab, setLocalSubTab] = useState<LocalSubTab>("v4");
  const [emergencyStop, setEmergencyStop] = useState(false);
  const [state, setState] = useState<ConquerExtendedState>(loadState);

  // Preserved Kali Setup & Assistant states
  const [shell, setShell] = useState<ShellType>("zsh");
  const [method, setMethod] = useState<InstallMethod>("both");
  const [authMode, setAuthMode] = useState<AuthMode>("google-oauth");
  const [commandName, setCommandName] = useState("ask");
  const [pendingPrompt, setPendingPrompt] = useState<string | null>(null);
  const [pendingChatPrompt, setPendingChatPrompt] = useState<{
    text: string;
    profile?: ChatProfileId;
  } | null>(null);
  const [requestedCommandSubTab, setRequestedCommandSubTab] =
    useState<CommandSubTab | null>(null);
  const [requestedPentestAdapter, setRequestedPentestAdapter] =
    useState<PentestAdapterId>("metasploit");
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement | null>(null);

  // Evidence deep-link
  const [preselectedAssetId, setPreselectedAssetId] = useState<string | null>(
    null
  );
  const [preselectedExplorationId, setPreselectedExplorationId] = useState<
    string | null
  >(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // ignore storage quota errors
    }
  }, [state]);

  useEffect(() => {
    if (!notifOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [notifOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "`") {
        e.preventDefault();
        setTerminalOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const parsedScope = useMemo(
    () => parseScopeYaml(state.scopeYaml),
    [state.scopeYaml]
  );

  const unreadCount = useMemo(
    () => state.notifications.filter((n) => !n.read).length,
    [state.notifications]
  );

  const logAudit = (entry: Omit<AuditLogEntry, "id" | "timestamp">) => {
    const now = new Date().toISOString();
    const full: AuditLogEntry = {
      ...entry,
      id: `aud-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: now,
    };
    const shouldNotify =
      entry.decision === "deny" ||
      entry.decision === "warn" ||
      entry.action === "emergency_stop_engaged" ||
      entry.action === "emergency_stop_released" ||
      entry.action === "sync_cisa_kev" ||
      entry.action === "generate_report" ||
      entry.action === "export_encrypted_vault" ||
      entry.action.startsWith("workflow_");
    const newNotif: AppNotification | null = shouldNotify
      ? {
          id: `ntf-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          title: `${entry.action} — ${entry.target}`,
          detail: entry.detail,
          severity:
            entry.decision === "deny"
              ? "critical"
              : entry.decision === "warn"
              ? "warn"
              : "info",
          read: false,
          timestamp: now,
        }
      : null;

    setState((prev) => ({
      ...prev,
      auditLogs: [full, ...prev.auditLogs].slice(0, 300),
      notifications: newNotif
        ? [newNotif, ...prev.notifications].slice(0, 60)
        : prev.notifications,
    }));
  };

  const handleCreateChatSession = (
    profile: ChatProfileId = "general",
    initialPrompt?: string
  ) => {
    const fresh = createInitialChatSession(
      profile,
      initialPrompt
        ? initialPrompt.slice(0, 42)
        : `جلسة ${new Date().toLocaleTimeString("ar-EG", {
            hour: "2-digit",
            minute: "2-digit",
          })}`
    );
    setState((prev) => ({
      ...prev,
      chatSessions: [fresh, ...prev.chatSessions],
      activeChatSessionId: fresh.id,
    }));
    if (initialPrompt) {
      setPendingChatPrompt({ text: initialPrompt, profile });
    }
  };

  const handleDeleteChatSession = (id: string) => {
    setState((prev) => {
      const remaining = prev.chatSessions.filter((s) => s.id !== id);
      if (remaining.length === 0) {
        const replacement = createInitialChatSession();
        return {
          ...prev,
          chatSessions: [replacement],
          activeChatSessionId: replacement.id,
        };
      }
      return {
        ...prev,
        chatSessions: remaining,
        activeChatSessionId:
          prev.activeChatSessionId === id
            ? remaining[0].id
            : prev.activeChatSessionId,
      };
    });
  };

  const handleUpdateChatSession = (
    id: string,
    updater: (s: ChatSessionRecord) => ChatSessionRecord
  ) => {
    setState((prev) => ({
      ...prev,
      chatSessions: prev.chatSessions.map((s) => (s.id === id ? updater(s) : s)),
    }));
  };

  const handleSendReportToChat = (markdown: string, title: string) => {
    const promptText = `لخّص وناقش التقرير الأمني التالي (${title})، وحدد أهم أولويات المعالجة الدفاعية بالترتيب:\n\n${markdown.slice(
      0,
      6000
    )}`;
    handleCreateChatSession("executive", promptText);
    setActiveTab("command");
    setRequestedCommandSubTab("chat");
  };

  const handleToggleEmergencyStop = () => {
    setEmergencyStop((prev) => {
      const next = !prev;
      if (next) {
        setState((s) => ({
          ...s,
          tasks: s.tasks.map((t) =>
            t.status === "running" ? { ...t, status: "stopped" } : t
          ),
        }));
      }
      logAudit({
        actor: "human",
        action: next ? "emergency_stop_engaged" : "emergency_stop_released",
        decision: next ? "deny" : "allow",
        target: "GLOBAL",
        detail: next
          ? "تم تفعيل الإيقاف الطارئ: تم إيقاف المهام الجارية ومنع طلبات الذكاء والمزامنة."
          : "تم إلغاء الإيقاف الطارئ واستئناف العمل المصرح به.",
        source: "EmergencyStopSystem",
      });
      return next;
    });
  };

  const handleOpenAssistant = (prompt?: string) => {
    if (prompt) setPendingPrompt(prompt);
    setActiveTab("local");
    setLocalSubTab("assistant");
  };

  const handleInspectEvidence = (assetId: string, explorationId?: string) => {
    setPreselectedAssetId(assetId);
    setPreselectedExplorationId(explorationId ?? null);
    setActiveTab("code");
    setCodeSubTab("http");
  };

  const handleAddAsset = (asset: AssetNode) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        assets: [...prev.workspace.assets, asset],
      },
    }));
  };

  const handleDeleteAsset = (id: string) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        assets: prev.workspace.assets.filter((a) => a.id !== id),
        explorations: prev.workspace.explorations.filter(
          (e) => e.anchorAssetId !== id
        ),
      },
    }));
  };

  const handleAddExplorations = (nodes: ExplorationNode[]) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        explorations: [...nodes, ...prev.workspace.explorations],
      },
    }));
  };

  const handleUpdateExplorationStatus = (
    id: string,
    status: ExplorationNode["status"],
    reason?: string
  ) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        explorations: prev.workspace.explorations.map((e) =>
          e.id === id
            ? { ...e, status, guardrailReason: reason ?? e.guardrailReason }
            : e
        ),
      },
    }));
    logAudit({
      actor: "human",
      action: `exploration_${status}`,
      decision:
        status === "approved" ? "allow" : status === "rejected" ? "deny" : "info",
      target: id,
      detail: reason ?? `تغيير حالة المهمة إلى ${status}`,
      source: "ApprovalGates",
    });
  };

  const handleDeleteExploration = (id: string) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        explorations: prev.workspace.explorations.filter((e) => e.id !== id),
      },
    }));
  };

  const handleReevaluateAll = () => {
    setState((prev) => {
      const updatedAssets = prev.workspace.assets.map((asset) => {
        const res = evaluateScopeGuardrail(
          asset.value,
          "",
          "low",
          prev.workspace.policy
        );
        return { ...asset, inScope: res.inScope };
      });
      const assetMap = new Map(updatedAssets.map((a) => [a.id, a]));
      const updatedExplorations = prev.workspace.explorations.map((exp) => {
        if (exp.status === "completed") return exp;
        const anchor = assetMap.get(exp.anchorAssetId);
        const res = evaluateScopeGuardrail(
          anchor?.value ?? "",
          exp.suggestedCheck,
          exp.riskLevel,
          prev.workspace.policy
        );
        return {
          ...exp,
          status: res.defaultStatus,
          guardrailReason: res.reason,
        };
      });
      return {
        ...prev,
        workspace: {
          ...prev.workspace,
          assets: updatedAssets,
          explorations: updatedExplorations,
        },
      };
    });
  };

  const handleAddEvidence = (evidence: HttpEvidence) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        evidences: [evidence, ...prev.workspace.evidences],
        explorations: evidence.explorationNodeId
          ? prev.workspace.explorations.map((e) =>
              e.id === evidence.explorationNodeId
                ? {
                    ...e,
                    status: "completed",
                    guardrailReason: `تم توثيق دليل HTTP: ${evidence.title}`,
                  }
                : e
            )
          : prev.workspace.explorations,
      },
    }));
    logAudit({
      actor: "worker",
      action: "analyze_http_evidence",
      decision: "info",
      target: evidence.title,
      detail: `درجة الخطورة: ${evidence.severity}`,
      source: "EvidenceAnalyzer",
    });
  };

  const handleDeleteEvidence = (id: string) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        evidences: prev.workspace.evidences.filter((e) => e.id !== id),
      },
    }));
  };

  const handleAddReport = (report: AssessmentReport) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        reports: [report, ...prev.workspace.reports],
      },
    }));
    logAudit({
      actor: "planner",
      action: "generate_report",
      decision: "info",
      target: report.title,
      detail: "تم إنشاء تقرير أمني بـ 14 قسماً وحفظه في المنصة.",
      source: "ReportsView",
    });
  };

  const handleDeleteReport = (id: string) => {
    setState((prev) => ({
      ...prev,
      workspace: {
        ...prev.workspace,
        reports: prev.workspace.reports.filter((r) => r.id !== id),
      },
    }));
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(state, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyber-conquer4-workspace-${new Date()
      .toISOString()
      .slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleRestoreFromVault = (plaintextJson: string) => {
    const parsed = JSON.parse(plaintextJson) as Partial<ConquerExtendedState>;
    const base = createInitialState();
    const loadedSessions =
      Array.isArray(parsed.chatSessions) && parsed.chatSessions.length > 0
        ? parsed.chatSessions
        : base.chatSessions;
    setState({
      ...base,
      ...parsed,
      workspace: parsed.workspace
        ? { ...base.workspace, ...parsed.workspace }
        : base.workspace,
      chatSessions: loadedSessions,
      activeChatSessionId: loadedSessions[0].id,
      workflowRuns: Array.isArray(parsed.workflowRuns)
        ? parsed.workflowRuns
        : [],
      notifications: Array.isArray(parsed.notifications)
        ? parsed.notifications
        : base.notifications,
      pentestAssessments:
        Array.isArray(parsed.pentestAssessments) &&
        parsed.pentestAssessments.length > 0
          ? parsed.pentestAssessments
          : base.pentestAssessments,
      activePentestAssessmentId:
        typeof parsed.activePentestAssessmentId === "string" &&
        Array.isArray(parsed.pentestAssessments) &&
        parsed.pentestAssessments.some(
          (a) => a.id === parsed.activePentestAssessmentId
        )
          ? parsed.activePentestAssessmentId
          : base.activePentestAssessmentId,
      pentestFindings: Array.isArray(parsed.pentestFindings)
        ? parsed.pentestFindings
        : [],
      pentestEvidences: Array.isArray(parsed.pentestEvidences)
        ? parsed.pentestEvidences
        : [],
      autonomousRuns: Array.isArray(parsed.autonomousRuns)
        ? parsed.autonomousRuns
        : [],
      activeAutonomousRunId:
        typeof parsed.activeAutonomousRunId === "string"
          ? parsed.activeAutonomousRunId
          : "",
    });
  };

  const handleUpdateProviderPolicy = (
    id: ModelProviderId,
    patch: Partial<ProviderPolicy>
  ) => {
    setState((prev) => ({
      ...prev,
      providerPolicies: prev.providerPolicies.map((p) =>
        p.id === id ? { ...p, ...patch } : p
      ),
    }));
  };

  const handleMoveProviderPriority = (
    id: ModelProviderId,
    direction: "up" | "down"
  ) => {
    setState((prev) => {
      const sorted = [...prev.providerPolicies].sort(
        (a, b) => a.priorityOrder - b.priorityOrder
      );
      const idx = sorted.findIndex((p) => p.id === id);
      const swapIdx = direction === "up" ? idx - 1 : idx + 1;
      if (idx < 0 || swapIdx < 0 || swapIdx >= sorted.length) return prev;
      const temp = sorted[idx].priorityOrder;
      sorted[idx] = { ...sorted[idx], priorityOrder: sorted[swapIdx].priorityOrder };
      sorted[swapIdx] = { ...sorted[swapIdx], priorityOrder: temp };
      return { ...prev, providerPolicies: sorted };
    });
  };

  const handleRecordUsage = (entry: ModelUsageEntry) => {
    setState((prev) => ({
      ...prev,
      usageLedger: [entry, ...prev.usageLedger].slice(0, 200),
    }));
  };

  const handleOpenCouncilChat = () => {
    const fresh = createInitialChatSession(
      "general",
      "جلسة مجلس AI Council",
      "ai_council"
    );
    setState((prev) => ({
      ...prev,
      chatSessions: [fresh, ...prev.chatSessions],
      activeChatSessionId: fresh.id,
    }));
    setActiveTab("command");
    setRequestedCommandSubTab("chat");
    setLauncherOpen(false);
  };

  const handleFrontFaceNavigate = (dest: FrontFaceDestination) => {
    if (dest.type === "tab") {
      setActiveTab(dest.tab);
      return;
    }
    if (dest.type === "command_sub") {
      setActiveTab("command");
      setRequestedCommandSubTab(dest.sub);
      return;
    }
    if (dest.type === "council") {
      handleOpenCouncilChat();
      return;
    }
    if (dest.type === "pentest_adapter") {
      setRequestedPentestAdapter(dest.adapterId);
      setActiveTab("pentest");
      return;
    }
    if (dest.type === "code_sub") {
      setCodeSubTab(dest.sub);
      setActiveTab("code");
      return;
    }
    if (dest.type === "knowledge_sub") {
      setKnowledgeSubTab(dest.sub);
      setActiveTab("knowledge");
    }
  };

  const navItems: Array<{
    id: PrimaryTab;
    label: string;
    hint: string;
    icon: typeof LayoutDashboard;
  }> = [
    { id: "control", label: "MOSTAFA CONTROL", hint: "Hub · 14 Engines · ARTEX", icon: Cpu },
    { id: "studio", label: "استوديو التقارير", hint: "Timeline · AI · Bounty", icon: FileText },
    { id: "ops_console", label: "الوكلاء وطرفية الفحص", hint: "3 Agents · Inbox · Diff", icon: Terminal },
    { id: "brakes", label: "المكابح وHAR", hint: "Budgets · argv · HAR", icon: ShieldAlert },
    { id: "bootstrap", label: "تهيئة Kali والنطاق", hint: "Bootstrap · ARTEX · WAF", icon: ShieldCheck },
    { id: "command", label: "مركز القيادة", hint: "Front · 3D · 143", icon: LayoutDashboard },
    { id: "autonomous", label: "المهمة التلقائية", hint: "URL · 6 Engines · Report", icon: Workflow },
    { id: "rag", label: "المعرفة وRAG", hint: "Index · Search · Cite", icon: Database },
    { id: "containers", label: "الحاويات والأدوات", hint: "10 Groups · Compose", icon: Box },
    { id: "brains", label: "مركز العقول", hint: "Multi-Model · Router", icon: BrainCircuit },
    { id: "pentest", label: "جناح Pentest", hint: "MSF · Hydra · Nuclei", icon: Target },
    { id: "network", label: "الشبكة والنطاق", hint: "Nmap · YAML · Drift", icon: Network },
    { id: "code", label: "الكود والثغرات", hint: "KEV/OSV/GHSA · 13 Langs", icon: ShieldAlert },
    { id: "knowledge", label: "المعرفة والتقارير", hint: "14-Sec · Vault · KB", icon: BookOpen },
    { id: "local", label: "الإعدادات المحلية", hint: "Secondary GGUF · Kali", icon: HardDrive },
  ];

  const activeNavMeta = navItems.find((n) => n.id === activeTab) ?? navItems[0];

  const kaliAppCategories: Array<{
    title: string;
    items: Array<{ label: string; sub: string; iconId: ToolIconId; go: () => void }>;
  }> = [
    {
      title: "01. القيادة والذكاء",
      items: [
        { label: "MOSTAFA CONTROL", sub: "Orchestration Hub & 14 Engines", iconId: "orchestrator", go: () => setActiveTab("control") },
        { label: "استوديو الذكاء والتقارير", sub: "Timeline · AI Explain · Bug Bounty", iconId: "report", go: () => setActiveTab("studio") },
        { label: "قاعدة المعرفة وRAG", sub: "Grounded Platform Index", iconId: "checkov", go: () => setActiveTab("rag") },
        { label: "مركز الحاويات والأدوات", sub: "Least-Privilege Compose", iconId: "ops", go: () => setActiveTab("containers") },
        { label: "الواجهة الرئيسية CONQUER 4", sub: "Front Face & Lab Map", iconId: "conquer_ai", go: () => { setActiveTab("command"); setRequestedCommandSubTab("face"); } },
        { label: "الوكلاء وطرفية الفحص", sub: "3-Agent API · Watch Folder", iconId: "terminal", go: () => setActiveTab("ops_console") },
        { label: "مكابح الاستقلالية وHAR", sub: "Budgets · argv · Framing", iconId: "scope", go: () => setActiveTab("brakes") },
        { label: "المهمة التلقائية الموحدة", sub: "6 Engines & Master Report", iconId: "workflow", go: () => setActiveTab("autonomous") },
        { label: "النواة العصبية 3D", sub: "Interactive Core", iconId: "core", go: () => { setActiveTab("command"); setRequestedCommandSubTab("core"); } },
        { label: "المحادثة الحية", sub: "Live Context Chat", iconId: "chat", go: () => { setActiveTab("command"); setRequestedCommandSubTab("chat"); } },
        { label: "مجلس الذكاء AI Council", sub: "Multi-Model Consensus", iconId: "council", go: handleOpenCouncilChat },
        { label: "مركز العقول والموجه", sub: "Claude · Gemini · OpenAI", iconId: "gateway", go: () => setActiveTab("brains") },
        { label: "سير العمل الآمن", sub: "Human-Gated Flows", iconId: "workflow", go: () => { setActiveTab("command"); setRequestedCommandSubTab("workflow"); } },
        { label: "مصفوفة القدرات (143)", sub: "Status Matrix", iconId: "matrix", go: () => { setActiveTab("command"); setRequestedCommandSubTab("matrix"); } },
        { label: "التشغيل والصحة", sub: "Ops & Resources", iconId: "ops", go: () => { setActiveTab("command"); setRequestedCommandSubTab("ops"); } },
      ],
    },
    {
      title: "02. جناح Pentest المضبوط",
      items: [
        { label: "إدارة التقييم وبوابة التصريح", sub: "RoE & Scope Gate", iconId: "orchestrator", go: () => setActiveTab("pentest") },
        { label: "Metasploit", sub: "Passive Report Adapter", iconId: "metasploit", go: () => { setRequestedPentestAdapter("metasploit"); setActiveTab("pentest"); } },
        { label: "Hydra", sub: "Auth Policy · Redacted", iconId: "hydra", go: () => { setRequestedPentestAdapter("hydra"); setActiveTab("pentest"); } },
        { label: "SQLmap", sub: "SQLi · CWE-89 Reports", iconId: "sqlmap", go: () => { setRequestedPentestAdapter("sqlmap"); setActiveTab("pentest"); } },
        { label: "FFUF", sub: "Web Path Discovery", iconId: "ffuf", go: () => { setRequestedPentestAdapter("ffuf"); setActiveTab("pentest"); } },
        { label: "Nuclei", sub: "Template JSONL Adapter", iconId: "nuclei", go: () => { setRequestedPentestAdapter("nuclei"); setActiveTab("pentest"); } },
        { label: "تهيئة Kali وScope & WAF", sub: "bootstrap_kali.sh · ARTEX", iconId: "scope", go: () => setActiveTab("bootstrap") },
        { label: "Nmap والنطاق YAML", sub: "Network & Drift", iconId: "nmap", go: () => setActiveTab("network") },
      ],
    },
    {
      title: "03. الكود والثغرات",
      items: [
        { label: "استخبارات الثغرات CISA KEV", sub: "Live Feed & Watchlist", iconId: "kev", go: () => { setActiveTab("code"); setCodeSubTab("vulns"); } },
        { label: "التحقق وكشف False Positive", sub: "Triage & Retest", iconId: "validate", go: () => { setActiveTab("code"); setCodeSubTab("validate"); } },
        { label: "مراجعة الكود (13 لغة)", sub: "Semgrep-style Audit", iconId: "semgrep", go: () => { setActiveTab("code"); setCodeSubTab("code"); } },
        { label: "محلل HTTP والويب", sub: "OWASP Evidence", iconId: "zap", go: () => { setActiveTab("code"); setCodeSubTab("http"); } },
        { label: "التهديدات وMITRE", sub: "IOC Classification", iconId: "mitre", go: () => { setActiveTab("code"); setCodeSubTab("threat"); } },
        { label: "الجنائيات وSHA-256", sub: "Chain of Custody", iconId: "forensics", go: () => { setActiveTab("code"); setCodeSubTab("forensics"); } },
      ],
    },
    {
      title: "04. التقارير والمحلي والطرفية",
      items: [
        { label: "طرفية المختبر الآمنة", sub: "Kali Console (Ctrl+`)", iconId: "terminal", go: () => setTerminalOpen(true) },
        { label: "التقارير (14 قسماً AR/EN)", sub: "Executive & Technical", iconId: "report", go: () => { setActiveTab("knowledge"); setKnowledgeSubTab("reports"); } },
        { label: "الخزنة المشفّرة AES-GCM", sub: "Local Encrypted Vault", iconId: "vault", go: () => { setActiveTab("knowledge"); setKnowledgeSubTab("vault"); } },
        { label: "قاعدة المعرفة المحلية", sub: "OWASP · NIST · CIS", iconId: "checkov", go: () => { setActiveTab("knowledge"); setKnowledgeSubTab("kb"); } },
        { label: "مركز التدقيق", sub: "Audit Ledger", iconId: "audit", go: () => { setActiveTab("knowledge"); setKnowledgeSubTab("audit"); } },
        { label: "حزمة V4 Deep وKali ask", sub: "Local Runtime & CLI", iconId: "kali", go: () => { setActiveTab("local"); setLocalSubTab("v4"); } },
      ],
    },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#070b11] text-slate-100">
      {/* Hybrid Kali Linux Top Panel */}
      <header className="border-b border-[#1f2b3c] bg-[#090e16]/95 sticky top-0 z-40">
        <div className="px-3 sm:px-5 h-14 flex items-center justify-between gap-4">
          {/* Zone 1: Kali Apps Launcher + Brand Wordmark */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setLauncherOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold cursor-pointer whitespace-nowrap transition-colors ${
                launcherOpen
                  ? "bg-cyan-500/20 border-cyan-500/60 text-cyan-200"
                  : "bg-[#0d131d] border-[#1f2b3c] text-slate-200 hover:border-cyan-500/50"
              }`}
              aria-label="قائمة تطبيقات كالي"
            >
              <Grid3x3 className="w-4 h-4 text-cyan-400" />
              <span className="hidden sm:inline">التطبيقات</span>
            </button>
            <button
              type="button"
              onClick={() => setSidebarOpen((v) => !v)}
              className="hidden lg:inline-flex items-center justify-center w-8 h-8 rounded-lg border border-[#1f2b3c] bg-[#0d131d] text-slate-400 hover:text-cyan-300 hover:border-cyan-500/50 cursor-pointer"
              aria-label="طي أو توسيع الشريط الجانبي"
            >
              {sidebarOpen ? (
                <PanelRightClose className="w-4 h-4" />
              ) : (
                <PanelRightOpen className="w-4 h-4" />
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("command")}
              className="font-cyber text-sm sm:text-base font-bold tracking-wider text-white whitespace-nowrap shrink-0 cursor-pointer flex items-center gap-2"
              dir="ltr"
            >
              <span>
                CYBER <span className="text-red-500">CONQUER</span>{" "}
                <span className="text-cyan-400">4</span>{" "}
                <span className="hidden xl:inline text-slate-400 font-normal text-xs">— MOSTAFA CONTROL</span>
              </span>
            </button>
          </div>

          {/* Zone 2: Clean Breadcrumb */}
          <div className="hidden md:flex items-center gap-2 text-xs font-mono text-slate-400 truncate">
            <span dir="ltr" className="text-cyan-400/90">kali@conquer4</span>
            <span>/</span>
            <span className="text-slate-200 font-sans font-medium truncate">
              {activeNavMeta.label}
            </span>
          </div>

          {/* Zone 3: Notification Center + E-Stop + Export CTA */}
          <div className="flex items-center gap-2 shrink-0">
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                className="relative inline-flex items-center justify-center w-9 h-9 rounded-lg border border-[#232834] bg-[#050608] text-slate-300 hover:border-red-500/60 hover:text-white cursor-pointer transition-colors"
                aria-label="مركز الإشعارات"
                title="Notification Center"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -left-1 min-w-[16px] h-4 px-1 rounded-full bg-red-600 text-[10px] font-mono font-bold text-white flex items-center justify-center tabular-nums">
                    {unreadCount > 9 ? "9+" : unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute left-0 mt-2 w-80 sm:w-96 rounded-xl border border-[#232834] bg-[#0C0E13] shadow-2xl z-50 overflow-hidden">
                  <div className="flex items-center justify-between px-3.5 py-2.5 border-b border-[#232834] bg-[#0A0C10]">
                    <span className="text-xs font-semibold text-white">
                      مركز الإشعارات ({unreadCount} غير مقروء)
                    </span>
                    <div className="flex items-center gap-2 text-[11px]">
                      <button
                        type="button"
                        onClick={() =>
                          setState((prev) => ({
                            ...prev,
                            notifications: prev.notifications.map((n) => ({
                              ...n,
                              read: true,
                            })),
                          }))
                        }
                        className="inline-flex items-center gap-1 text-slate-400 hover:text-emerald-400 cursor-pointer"
                      >
                        <CheckCheck className="w-3.5 h-3.5" />
                        <span>قراءة الكل</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setState((prev) => ({ ...prev, notifications: [] }))
                        }
                        className="text-slate-500 hover:text-red-400 cursor-pointer"
                        aria-label="مسح الإشعارات"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="max-h-80 overflow-y-auto divide-y divide-[#232834]/60">
                    {state.notifications.length === 0 ? (
                      <div className="py-8 text-center text-xs text-slate-500">
                        لا توجد إشعارات حالياً.
                      </div>
                    ) : (
                      state.notifications.map((n) => (
                        <div
                          key={n.id}
                          onClick={() =>
                            setState((prev) => ({
                              ...prev,
                              notifications: prev.notifications.map((item) =>
                                item.id === n.id ? { ...item, read: true } : item
                              ),
                            }))
                          }
                          className={`px-3.5 py-2.5 cursor-pointer hover:bg-white/[0.02] ${
                            n.read ? "opacity-70" : "bg-red-950/10"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span
                              className={`font-semibold truncate ${
                                n.severity === "critical"
                                  ? "text-red-400"
                                  : n.severity === "warn"
                                  ? "text-amber-400"
                                  : "text-slate-100"
                              }`}
                            >
                              {n.title}
                            </span>
                            <span className="text-[10px] font-mono text-slate-500 shrink-0" dir="ltr">
                              {n.timestamp.slice(11, 16)}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-2 leading-relaxed">
                            {n.detail}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setTerminalOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-mono font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer border ${
                terminalOpen
                  ? "bg-cyan-500/20 border-cyan-500/60 text-cyan-200"
                  : "bg-[#050608] border-[#232834] text-slate-300 hover:border-cyan-500/60 hover:text-cyan-200"
              }`}
              title="Safe Kali Terminal (Ctrl + `)"
              aria-label="فتح أو إغلاق الطرفية"
            >
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              <span className="hidden sm:inline" dir="ltr">
                &gt;_
              </span>
            </button>

            <button
              type="button"
              onClick={handleToggleEmergencyStop}
              className={`inline-flex items-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer border ${
                emergencyStop
                  ? "bg-red-950 border-red-500 text-red-200"
                  : "bg-[#050608] border-[#232834] text-slate-300 hover:border-red-500/60 hover:text-red-300"
              }`}
              title="Emergency Stop System"
            >
              <OctagonX className="w-3.5 h-3.5 text-red-500" />
              <span className="hidden sm:inline">
                {emergencyStop ? "إلغاء الإيقاف" : "E-Stop"}
              </span>
            </button>
            <a
              href="/api/conquer/download-v4?kind=sh"
              download="setup-conquer4-v4.sh"
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>تصدير الحزمة</span>
            </a>
          </div>
        </div>
      </header>

      {/* Kali Applications Launcher Drawer */}
      {launcherOpen && (
        <div className="fixed inset-0 z-50 bg-black/60" onClick={() => setLauncherOpen(false)}>
          <div
            className="max-w-4xl mx-auto mt-16 mx-4 sm:mx-auto rounded-xl border border-[#1f2b3c] bg-[#0d131d] shadow-2xl p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-3">
              <div>
                <div className="font-cyber text-xs text-cyan-400 tracking-widest" dir="ltr">
                  KALI APPLICATIONS LAUNCHER
                </div>
                <div className="text-sm font-bold text-white mt-0.5">
                  مشغّل أدوات ومحركات CYBER CONQUER 4 (143 قدرة)
                </div>
              </div>
              <button
                type="button"
                onClick={() => setLauncherOpen(false)}
                className="p-1.5 rounded-lg border border-[#1f2b3c] text-slate-400 hover:text-white cursor-pointer"
                aria-label="إغلاق"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 max-h-[70vh] overflow-y-auto">
              {kaliAppCategories.map((cat) => (
                <div key={cat.title} className="space-y-2">
                  <div className="text-[11px] font-semibold text-cyan-300 border-b border-[#1f2b3c] pb-1">
                    {cat.title}
                  </div>
                  <div className="space-y-1">
                    {cat.items.map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        onClick={() => {
                          item.go();
                          setLauncherOpen(false);
                        }}
                        className="w-full text-right px-2 py-1.5 rounded-lg text-xs text-slate-200 hover:text-white hover:bg-cyan-500/12 border border-transparent hover:border-cyan-500/30 transition-colors cursor-pointer flex items-center gap-2.5"
                      >
                        <ToolIcon id={item.iconId} size="sm" />
                        <div className="min-w-0 flex-1">
                          <div className="text-xs font-medium truncate">{item.label}</div>
                          <div className="text-[10px] font-mono text-slate-500 truncate" dir="ltr">
                            {item.sub}
                          </div>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Emergency Stop Banner */}
      {emergencyStop && (
        <div className="bg-red-950/70 border-b border-red-500/60 px-4 py-2.5 text-center text-xs text-red-100 font-medium">
          تم تفعيل نظام الإيقاف الطارئ (Emergency Stop) — جميع طلبات الذكاء الاصطناعي ومزامنة CISA KEV وتشغيل طابور المهام متوقفة مؤقتاً.
        </div>
      )}

      {/* Unified Kali Shell: Persistent Sidebar + Main Workspace */}
      <div className="flex-1 flex min-w-0">
        {sidebarOpen && (
          <aside
            aria-label="شريط كالي الجانبي"
            className="hidden lg:flex w-60 shrink-0 flex-col border-l border-[#1f2b3c] bg-[#0a0f17] p-3 gap-1.5"
          >
            <div className="px-2.5 py-2 text-[10px] font-mono text-slate-500 uppercase tracking-wider" dir="ltr">
              Workspaces
            </div>
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-right transition-colors cursor-pointer border ${
                    active
                      ? "bg-cyan-500/12 border-cyan-500/40 text-white"
                      : "border-transparent text-slate-400 hover:text-slate-100 hover:bg-white/[0.03]"
                  }`}
                >
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      active ? "text-cyan-400" : "text-slate-500"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{item.label}</div>
                    <div className="text-[10px] font-mono text-slate-500 truncate" dir="ltr">
                      {item.hint}
                    </div>
                  </div>
                </button>
              );
            })}
            <div className="mt-auto pt-3 border-t border-[#1f2b3c] px-2 space-y-2 text-[11px] text-slate-400">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span>Capabilities</span>
                <span className="text-cyan-400 tabular-nums">143</span>
              </div>
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span>Audit Logs</span>
                <span className="text-slate-300 tabular-nums">{state.auditLogs.length}</span>
              </div>
              <button
                type="button"
                onClick={() => setTerminalOpen((v) => !v)}
                className="w-full py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-slate-200 text-xs font-mono font-semibold cursor-pointer inline-flex items-center justify-center gap-1.5"
                dir="ltr"
              >
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>Terminal &gt;_</span>
              </button>
              <button
                type="button"
                onClick={handleOpenCouncilChat}
                className="w-full py-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-950/60 text-cyan-200 text-xs font-semibold cursor-pointer"
              >
                تشغيل AI Council
              </button>
            </div>
          </aside>
        )}

        <main
          className={`flex-1 min-w-0 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6 ${
            terminalOpen ? "pb-[340px]" : ""
          }`}
        >
          {/* Mobile Nav Switcher */}
          <div className="flex lg:hidden items-center gap-1 p-1 rounded-lg bg-[#0d131d] border border-[#1f2b3c] overflow-x-auto">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`py-2 px-3 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  activeTab === item.id
                    ? "bg-cyan-500/20 text-cyan-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

        {/* 1. Command Center */}
        {activeTab === "command" && (
          <CommandCenterView
            emergencyStop={emergencyStop}
            assets={state.workspace.assets}
            explorations={state.workspace.explorations}
            evidences={state.workspace.evidences}
            nmapHosts={state.nmapHosts}
            codeReviews={state.codeReviews}
            threats={state.threats}
            custodyItems={state.custodyItems}
            auditLogs={state.auditLogs}
            parsedScope={parsedScope}
            traces={state.traces}
            engagements={state.engagements}
            activeEngagementId={state.activeEngagementId}
            onSelectEngagement={(activeEngagementId) =>
              setState((prev) => ({ ...prev, activeEngagementId }))
            }
            onAddEngagement={(rec) =>
              setState((prev) => ({
                ...prev,
                engagements: [rec, ...prev.engagements],
              }))
            }
            tasks={state.tasks}
            onAddTask={(task) =>
              setState((prev) => ({ ...prev, tasks: [task, ...prev.tasks] }))
            }
            onUpdateTaskStatus={(id, status) =>
              setState((prev) => ({
                ...prev,
                tasks: prev.tasks.map((t) =>
                  t.id === id ? { ...t, status } : t
                ),
              }))
            }
            onDeleteTask={(id) =>
              setState((prev) => ({
                ...prev,
                tasks: prev.tasks.filter((t) => t.id !== id),
              }))
            }
            findings={state.findings}
            reportsCount={state.workspace.reports.length}
            onAddTrace={(trace) =>
              setState((prev) => ({
                ...prev,
                traces: [trace, ...prev.traces].slice(0, 50),
              }))
            }
            onLogAudit={logAudit}
            onNavigateSection={(sec) => setActiveTab(sec)}
            requestedSubTab={requestedCommandSubTab}
            onConsumeRequestedSubTab={() => setRequestedCommandSubTab(null)}
            chatSessions={state.chatSessions}
            activeChatSessionId={state.activeChatSessionId}
            onSelectChatSession={(activeChatSessionId) =>
              setState((prev) => ({ ...prev, activeChatSessionId }))
            }
            onCreateChatSession={handleCreateChatSession}
            onDeleteChatSession={handleDeleteChatSession}
            onUpdateChatSession={handleUpdateChatSession}
            pendingChatPrompt={pendingChatPrompt}
            onConsumePendingChatPrompt={() => setPendingChatPrompt(null)}
            cachedVulns={state.cachedVulns}
            watchlist={state.watchlist}
            lastVulnSyncAt={state.lastVulnSyncAt}
            workflowRuns={state.workflowRuns}
            onAddWorkflowRun={(run) =>
              setState((prev) => ({
                ...prev,
                workflowRuns: [run, ...prev.workflowRuns].slice(0, 30),
              }))
            }
            onUpdateWorkflowRun={(id, run) =>
              setState((prev) => ({
                ...prev,
                workflowRuns: prev.workflowRuns.map((r) =>
                  r.id === id ? run : r
                ),
              }))
            }
            providerPolicies={state.providerPolicies}
            onRecordUsage={handleRecordUsage}
            onFrontFaceNavigate={handleFrontFaceNavigate}
            onOpenTerminal={() => setTerminalOpen(true)}
            pentestFindingsCount={state.pentestFindings.length}
          />
        )}

        {/* 0. MOSTAFA CONTROL Orchestration Hub */}
        {activeTab === "control" && (
          <MostafaControlView
            onNavigate={handleFrontFaceNavigate}
            onOpenTerminal={() => setTerminalOpen(true)}
          />
        )}

        {/* 0.2 Kali-Style 3-Agent Defensive Console */}
        {activeTab === "ops_console" && (
          <KaliAgentsConsoleView
            parsedScope={parsedScope}
            onLogAudit={logAudit}
            onImportFindingsToSuite={(incoming) =>
              setState((prev) => {
                const existingHashes = new Set(
                  prev.pentestFindings.map((f) => f.fingerprintSha256).filter(Boolean)
                );
                const fresh = incoming.filter(
                  (f) => !f.fingerprintSha256 || !existingHashes.has(f.fingerprintSha256)
                );
                if (fresh.length === 0) return prev;
                return {
                  ...prev,
                  pentestFindings: [...fresh, ...prev.pentestFindings].slice(0, 500),
                };
              })
            }
          />
        )}

        {/* 0.22 Guardrail Brakes, Budgets, Argv Policy & HAR Importer */}
        {activeTab === "brakes" && (
          <GuardrailBrakesView
            policy={state.workspace.policy}
            currentTurnsCount={state.workspace.explorations.length}
            onUpdatePolicy={(updater) =>
              setState((prev) => ({
                ...prev,
                workspace: {
                  ...prev.workspace,
                  policy: updater(prev.workspace.policy),
                },
              }))
            }
            onImportHarEvidence={(newAssets, newEvidences) =>
              setState((prev) => {
                const existingValues = new Set(
                  prev.workspace.assets.map((a) => a.value.toLowerCase())
                );
                const freshAssets = newAssets.filter(
                  (a) => !existingValues.has(a.value.toLowerCase())
                );
                return {
                  ...prev,
                  workspace: {
                    ...prev.workspace,
                    assets: [...prev.workspace.assets, ...freshAssets],
                    evidences: [...newEvidences, ...prev.workspace.evidences].slice(0, 200),
                  },
                };
              })
            }
            onLogAudit={logAudit}
          />
        )}

        {/* 0.23 Intelligence & Bug Bounty Studio */}
        {activeTab === "studio" && (
          <IntelligenceStudioView
            policy={state.workspace.policy}
            assets={state.workspace.assets}
            explorations={state.workspace.explorations}
            evidences={state.workspace.evidences}
            pentestFindings={state.pentestFindings}
            codeReviews={state.codeReviews}
            nmapHosts={state.nmapHosts}
          />
        )}

        {/* 0.25 First-Run Bootstrap, ARTEX 8787 Probe & Scope/WAF Profiles */}
        {activeTab === "bootstrap" && (
          <BootstrapAndScopeView
            profiles={state.scopeWafProfiles}
            onSaveProfile={(profile) =>
              setState((prev) => ({
                ...prev,
                scopeWafProfiles: [profile, ...prev.scopeWafProfiles],
              }))
            }
            onDeleteProfile={(id) =>
              setState((prev) => ({
                ...prev,
                scopeWafProfiles: prev.scopeWafProfiles.filter((p) => p.id !== id),
              }))
            }
            onApplyProfileToScopeYaml={(yaml) =>
              setState((prev) => ({ ...prev, scopeYaml: yaml }))
            }
            onNavigate={handleFrontFaceNavigate}
            onLogAudit={logAudit}
          />
        )}

        {/* 0.5 Platform Knowledge System & Grounded RAG */}
        {activeTab === "rag" && <KnowledgeRagView />}

        {/* 0.75 Container & Tool Ecosystem */}
        {activeTab === "containers" && <ContainerCenterView />}

        {/* 1.25 CONQUER Autonomous Security Workflow */}
        {activeTab === "autonomous" && (
          <AutonomousWorkflowView
            emergencyStop={emergencyStop}
            parsedScope={parsedScope}
            runs={state.autonomousRuns}
            activeRunId={state.activeAutonomousRunId}
            onSelectRun={(activeAutonomousRunId) =>
              setState((prev) => ({ ...prev, activeAutonomousRunId }))
            }
            onAddRun={(run) =>
              setState((prev) => ({
                ...prev,
                autonomousRuns: [run, ...prev.autonomousRuns].slice(0, 25),
                activeAutonomousRunId: run.id,
              }))
            }
            onUpdateRun={(id, updater) =>
              setState((prev) => ({
                ...prev,
                autonomousRuns: prev.autonomousRuns.map((r) =>
                  r.id === id ? updater(r) : r
                ),
              }))
            }
            onDeleteRun={(id) =>
              setState((prev) => {
                const rest = prev.autonomousRuns.filter((r) => r.id !== id);
                return {
                  ...prev,
                  autonomousRuns: rest,
                  activeAutonomousRunId:
                    prev.activeAutonomousRunId === id
                      ? rest[0]?.id ?? ""
                      : prev.activeAutonomousRunId,
                };
              })
            }
            assets={state.workspace.assets}
            nmapHosts={state.nmapHosts}
            httpEvidences={state.workspace.evidences}
            codeReviews={state.codeReviews}
            threats={state.threats}
            cachedVulns={state.cachedVulns}
            watchlist={state.watchlist}
            custodyItems={state.custodyItems}
            auditLogs={state.auditLogs}
            explorations={state.workspace.explorations}
            pentestFindings={state.pentestFindings}
            onLogAudit={logAudit}
            onSendReportToChat={handleSendReportToChat}
          />
        )}

        {/* 1.5 CONQUER AI Brain Center (Items 118–134) */}
        {activeTab === "brains" && (
          <BrainCenterView
            emergencyStop={emergencyStop}
            policies={state.providerPolicies}
            usageLedger={state.usageLedger}
            onUpdatePolicy={handleUpdateProviderPolicy}
            onMovePriority={handleMoveProviderPriority}
            onClearUsage={() =>
              setState((prev) => ({ ...prev, usageLedger: [] }))
            }
            onOpenChatWithCouncil={handleOpenCouncilChat}
          />
        )}

        {/* 1.75 Controlled Pentest Integration (Items 135–143) */}
        {activeTab === "pentest" && (
          <PentestManagerView
            key={requestedPentestAdapter}
            initialAdapterId={requestedPentestAdapter}
            emergencyStop={emergencyStop}
            parsedScope={parsedScope}
            assessments={state.pentestAssessments}
            activeAssessmentId={state.activePentestAssessmentId}
            onSelectAssessment={(activePentestAssessmentId) =>
              setState((prev) => ({ ...prev, activePentestAssessmentId }))
            }
            onAddAssessment={(rec) =>
              setState((prev) => ({
                ...prev,
                pentestAssessments: [rec, ...prev.pentestAssessments],
                activePentestAssessmentId: rec.id,
              }))
            }
            onUpdateAssessment={(id, patch) =>
              setState((prev) => ({
                ...prev,
                pentestAssessments: prev.pentestAssessments.map((a) =>
                  a.id === id ? { ...a, ...patch } : a
                ),
              }))
            }
            findings={state.pentestFindings}
            onAddFindings={(items) =>
              setState((prev) => ({
                ...prev,
                pentestFindings: [...items, ...prev.pentestFindings],
              }))
            }
            onUpdateFinding={(id, patch) =>
              setState((prev) => ({
                ...prev,
                pentestFindings: prev.pentestFindings.map((f) =>
                  f.id === id ? { ...f, ...patch } : f
                ),
              }))
            }
            onDeleteFinding={(id) =>
              setState((prev) => ({
                ...prev,
                pentestFindings: prev.pentestFindings.filter((f) => f.id !== id),
              }))
            }
            evidences={state.pentestEvidences}
            onAddEvidence={(ev) =>
              setState((prev) => ({
                ...prev,
                pentestEvidences: [ev, ...prev.pentestEvidences],
              }))
            }
            onLogAudit={logAudit}
            onSendReportToChat={handleSendReportToChat}
          />
        )}

        {/* 2. Network, Nmap, Drift & YAML Scope */}
        {activeTab === "network" && (
          <NetworkScopeView
            policy={state.workspace.policy}
            assets={state.workspace.assets}
            explorations={state.workspace.explorations}
            nmapHosts={state.nmapHosts}
            baseline={state.baseline}
            onSaveBaseline={(baseline) =>
              setState((prev) => ({ ...prev, baseline }))
            }
            scopeYaml={state.scopeYaml}
            parsedScope={parsedScope}
            onUpdateScopeYaml={(scopeYaml) =>
              setState((prev) => ({ ...prev, scopeYaml }))
            }
            onSetNmapHosts={(nmapHosts) =>
              setState((prev) => ({ ...prev, nmapHosts }))
            }
            onUpdatePolicy={(policy) =>
              setState((prev) => ({
                ...prev,
                workspace: { ...prev.workspace, policy },
              }))
            }
            onAddAsset={handleAddAsset}
            onDeleteAsset={handleDeleteAsset}
            onAddExplorations={handleAddExplorations}
            onUpdateExplorationStatus={handleUpdateExplorationStatus}
            onDeleteExploration={handleDeleteExploration}
            onReevaluateAll={handleReevaluateAll}
            onInspectEvidence={handleInspectEvidence}
            onLogAudit={logAudit}
            evidencesCount={state.workspace.evidences.length}
            onOpenBrakes={() => setActiveTab("brakes")}
          />
        )}

        {/* 3. Vulns, Validation, Code, Web/HTTP, Threat & Forensics */}
        {activeTab === "code" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#232834] pb-4">
              <div>
                <h1 className="text-xl font-bold text-white">
                  الثغرات والتحقق والكود والتهديدات والجنائيات
                </h1>
                <p className="text-xs text-slate-400 mt-1">
                  مزامنة CISA KEV وWatchlist · كشف الإيجابيات الكاذبة وإعادة الاختبار · مراجعة 13 لغة · تحليل HTTP وMITRE وSHA-256.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0A0C10] border border-[#232834]">
                {(
                  [
                    { id: "vulns", label: "استخبارات الثغرات" },
                    { id: "validate", label: "التحقق والمعالجة" },
                    { id: "code", label: "الكود (13 لغة)" },
                    { id: "http", label: "HTTP والويب" },
                    { id: "threat", label: "التهديدات" },
                    { id: "forensics", label: "السجلات والحيازة" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setCodeSubTab(t.id)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap cursor-pointer ${
                      codeSubTab === t.id
                        ? "bg-red-600/20 text-red-300 border border-red-500/40"
                        : "text-slate-400 hover:text-white border border-transparent"
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            {codeSubTab === "vulns" && (
              <VulnerabilityIntelView
                emergencyStop={emergencyStop}
                cachedVulns={state.cachedVulns}
                lastSyncAt={state.lastVulnSyncAt}
                watchlist={state.watchlist}
                nmapHosts={state.nmapHosts}
                onSyncSuccess={(items, fetchedAt) =>
                  setState((prev) => ({
                    ...prev,
                    cachedVulns: items,
                    lastVulnSyncAt: fetchedAt,
                  }))
                }
                onAddWatchItem={(item) =>
                  setState((prev) => ({
                    ...prev,
                    watchlist: [item, ...prev.watchlist],
                  }))
                }
                onUpdateWatchStatus={(id, status) =>
                  setState((prev) => ({
                    ...prev,
                    watchlist: prev.watchlist.map((w) =>
                      w.id === id ? { ...w, status } : w
                    ),
                  }))
                }
                onDeleteWatchItem={(id) =>
                  setState((prev) => ({
                    ...prev,
                    watchlist: prev.watchlist.filter((w) => w.id !== id),
                  }))
                }
                onLogAudit={logAudit}
              />
            )}

            {codeSubTab === "validate" && (
              <FindingValidationView
                emergencyStop={emergencyStop}
                findings={state.findings}
                nmapHosts={state.nmapHosts}
                evidences={state.workspace.evidences}
                codeReviews={state.codeReviews}
                onAddFinding={(f) =>
                  setState((prev) => ({
                    ...prev,
                    findings: [f, ...prev.findings],
                  }))
                }
                onUpdateFinding={(id, patch) =>
                  setState((prev) => ({
                    ...prev,
                    findings: prev.findings.map((f) =>
                      f.id === id ? { ...f, ...patch } : f
                    ),
                  }))
                }
                onDeleteFinding={(id) =>
                  setState((prev) => ({
                    ...prev,
                    findings: prev.findings.filter((f) => f.id !== id),
                  }))
                }
                onLogAudit={logAudit}
              />
            )}

            {codeSubTab === "code" && (
              <CodeReviewView
                reviews={state.codeReviews}
                onAddReview={(record) =>
                  setState((prev) => ({
                    ...prev,
                    codeReviews: [record, ...prev.codeReviews],
                  }))
                }
                onDeleteReview={(id) =>
                  setState((prev) => ({
                    ...prev,
                    codeReviews: prev.codeReviews.filter((r) => r.id !== id),
                  }))
                }
                onLogAudit={logAudit}
              />
            )}

            {codeSubTab === "http" && (
              <EvidenceAnalyzerView
                assets={state.workspace.assets}
                explorations={state.workspace.explorations}
                evidences={state.workspace.evidences}
                enablePromptGuard={state.workspace.policy.promptInjectionGuard}
                preselectedAssetId={preselectedAssetId}
                preselectedExplorationId={preselectedExplorationId}
                onConsumePreselection={() => {
                  setPreselectedAssetId(null);
                  setPreselectedExplorationId(null);
                }}
                onAddEvidence={handleAddEvidence}
                onDeleteEvidence={handleDeleteEvidence}
              />
            )}

            {codeSubTab === "threat" && (
              <ThreatLabView
                threats={state.threats}
                onAddThreat={(record) =>
                  setState((prev) => ({
                    ...prev,
                    threats: [record, ...prev.threats],
                  }))
                }
                onDeleteThreat={(id) =>
                  setState((prev) => ({
                    ...prev,
                    threats: prev.threats.filter((t) => t.id !== id),
                  }))
                }
                onLogAudit={logAudit}
              />
            )}

            {codeSubTab === "forensics" && (
              <ForensicsLogsView
                custodyItems={state.custodyItems}
                onAddCustody={(item) =>
                  setState((prev) => ({
                    ...prev,
                    custodyItems: [item, ...prev.custodyItems],
                  }))
                }
                onUpdateCustodyStatus={(id, integrityStatus) =>
                  setState((prev) => ({
                    ...prev,
                    custodyItems: prev.custodyItems.map((c) =>
                      c.id === id ? { ...c, integrityStatus } : c
                    ),
                  }))
                }
                onDeleteCustody={(id) =>
                  setState((prev) => ({
                    ...prev,
                    custodyItems: prev.custodyItems.filter((c) => c.id !== id),
                  }))
                }
                onLogAudit={logAudit}
              />
            )}
          </div>
        )}

        {/* 4. Knowledge Base, Encrypted Vault, Reports & Audit Center */}
        {activeTab === "knowledge" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#232834] pb-4">
              <div>
                <h1 className="text-xl font-bold text-white">
                  قاعدة المعرفة وخزنة الأدلة والتقارير والتدقيق
                </h1>
                <p className="text-xs text-slate-400 mt-1">
                  تقارير ثنائية اللغة (14 قسماً) · خزنة مشفّرة محلياً AES-GCM · مراجع MITRE/CWE/OWASP/NIST/CIS · مركز التدقيق.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0A0C10] border border-[#232834]">
                {(
                  [
                    { id: "reports", label: "التقارير (AR/EN)" },
                    { id: "vault", label: "الخزنة المشفرة" },
                    { id: "kb", label: "قاعدة المعرفة" },
                    { id: "audit", label: "مركز التدقيق" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setKnowledgeSubTab(t.id)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap cursor-pointer ${
                      knowledgeSubTab === t.id
                        ? "bg-red-600/20 text-red-300 border border-red-500/40"
                        : "text-slate-400 hover:text-white border border-transparent"
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            {knowledgeSubTab === "reports" && (
              <ReportsView
                policy={state.workspace.policy}
                assets={state.workspace.assets}
                explorations={state.workspace.explorations}
                evidences={state.workspace.evidences}
                nmapHosts={state.nmapHosts}
                codeReviews={state.codeReviews}
                threats={state.threats}
                custodyItems={state.custodyItems}
                reports={state.workspace.reports}
                onAddReport={handleAddReport}
                onDeleteReport={handleDeleteReport}
                onExportJson={handleExportJson}
                onSendReportToChat={handleSendReportToChat}
              />
            )}

            {knowledgeSubTab === "vault" && (
              <EvidenceVaultView
                workspaceJson={JSON.stringify(state)}
                onRestoreJson={handleRestoreFromVault}
                onLogAudit={logAudit}
              />
            )}

            {knowledgeSubTab === "kb" && <KnowledgeBaseView />}

            {knowledgeSubTab === "audit" && (
              <AuditLogView
                logs={state.auditLogs}
                onClearLogs={() =>
                  setState((prev) => ({ ...prev, auditLogs: [] }))
                }
              />
            )}
          </div>
        )}

        {/* 5. Local Model Hub, Tool Registry & Preserved Kali/ARTEX tools */}
        {activeTab === "local" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#232834] pb-4">
              <div>
                <h1 className="text-xl font-bold text-white">
                  النموذج المحلي وسجل الأدوات وأدوات Kali
                </h1>
                <p className="text-xs text-slate-400 mt-1">
                  حزمة CONQUER4 V4 Deep و Ollama · سجل الأدوات وموجه النماذج · حزمة ARTEX ومساعد الطرفية.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0A0C10] border border-[#232834]">
                {(
                  [
                    { id: "v4", label: "V4 Deep و Plugins" },
                    { id: "tools", label: "الأدوات وموجه النماذج" },
                    { id: "kit", label: "حزمة ARTEX" },
                    { id: "setup", label: "تثبيت ask" },
                    { id: "assistant", label: "المساعد المباشر" },
                    { id: "library", label: "مكتبة الأوامر" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setLocalSubTab(t.id)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap cursor-pointer ${
                      localSubTab === t.id
                        ? "bg-red-600/20 text-red-300 border border-red-500/40"
                        : "text-slate-400 hover:text-white border border-transparent"
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            {localSubTab === "v4" && <LocalModelHubView />}

            {localSubTab === "tools" && <ToolsAndModelsView />}

            {localSubTab === "kit" && (
              <ArtexKitView
                config={state.workspace.kitConfig}
                onChange={(kitConfig) =>
                  setState((prev) => ({
                    ...prev,
                    workspace: { ...prev.workspace, kitConfig },
                  }))
                }
              />
            )}

            {localSubTab === "setup" && (
              <SetupGuideView
                shell={shell}
                setShell={setShell}
                method={method}
                setMethod={setMethod}
                authMode={authMode}
                setAuthMode={setAuthMode}
                commandName={commandName}
                setCommandName={setCommandName}
                onOpenAssistant={handleOpenAssistant}
              />
            )}

            {localSubTab === "assistant" && (
              <LiveAssistantView
                pendingPrompt={pendingPrompt}
                onConsumePendingPrompt={() => setPendingPrompt(null)}
              />
            )}

            {localSubTab === "library" && (
              <CommandLibraryView
                commandName={commandName}
                onAskGeminiAboutCommand={handleOpenAssistant}
              />
            )}
          </div>
        )}
        </main>
      </div>

      <footer className="border-t border-[#1f2b3c] py-4 bg-[#090e16]">
        <div className="px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500">
          <span>
            <span className="font-cyber text-slate-300" dir="ltr">
              CYBER <span className="text-red-500">CONQUER</span>{" "}
              <span className="text-cyan-400">4</span>
            </span>{" "}
            · {CONQUER_V4_INFO.founder} · 143 قدرة موثقة · منصة تحليل أمني دفاعي مصرح به
          </span>
          <button
            type="button"
            onClick={() => setState(createInitialState())}
            className="text-slate-500 hover:text-cyan-400 transition-colors cursor-pointer underline underline-offset-4"
          >
            إعادة ضبط بيانات المختبر الافتراضية
          </button>
        </div>
      </footer>

      <ConquerTerminalDrawer
        open={terminalOpen}
        onClose={() => setTerminalOpen(false)}
        emergencyStop={emergencyStop}
        parsedScope={parsedScope}
        scopeYaml={state.scopeYaml}
        assets={state.workspace.assets}
        nmapHosts={state.nmapHosts}
        codeReviews={state.codeReviews}
        threats={state.threats}
        httpEvidences={state.workspace.evidences}
        validatedFindings={state.findings}
        pentestAssessments={state.pentestAssessments}
        pentestFindings={state.pentestFindings}
        pentestEvidences={state.pentestEvidences}
        cachedVulns={state.cachedVulns}
        watchlist={state.watchlist}
        auditLogs={state.auditLogs}
        onNavigate={handleFrontFaceNavigate}
        onLogAudit={logAudit}
      />
    </div>
  );
}
