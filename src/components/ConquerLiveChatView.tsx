import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  ListPlus,
  Loader2,
  MessageSquarePlus,
  Mic,
  MicOff,
  Search,
  Send,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  Volume2,
  X,
} from "lucide-react";
import {
  CHAT_PROFILES,
  type ChatMessageRecord,
  type ChatProfileId,
  type ChatSessionRecord,
} from "../types/chat";
import {
  MODEL_CAPABILITY_REGISTRY,
  type BrainSelectionId,
  type CouncilSynthesisResult,
  type ModelProviderId,
  type ModelUsageEntry,
  type ProviderPolicy,
} from "../types/models";
import type { AssetNode, HttpEvidence } from "../types/artex";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  NmapHostRecord,
} from "../types/conquer";
import type {
  QueueTask,
  ValidatedFinding,
  VulnRecord,
  WatchlistItem,
} from "../types/expansion";
import { redactSecrets } from "../utils/securityGuards";
import { MarkdownViewer } from "./MarkdownViewer";

interface ConquerLiveChatViewProps {
  emergencyStop: boolean;
  sessions: ChatSessionRecord[];
  activeSessionId: string;
  onSelectSession: (id: string) => void;
  onCreateSession: (profile?: ChatProfileId, initialPrompt?: string) => void;
  onDeleteSession: (id: string) => void;
  onUpdateSession: (
    id: string,
    updater: (s: ChatSessionRecord) => ChatSessionRecord
  ) => void;
  pendingChatPrompt: { text: string; profile?: ChatProfileId } | null;
  onConsumePendingPrompt: () => void;
  // Live workspace context
  assets: AssetNode[];
  nmapHosts: NmapHostRecord[];
  evidences: HttpEvidence[];
  codeReviews: CodeReviewRecord[];
  findings: ValidatedFinding[];
  cachedVulns: VulnRecord[];
  watchlist: WatchlistItem[];
  lastVulnSyncAt: string | null;
  onCreateTaskFromChat: (task: QueueTask) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  providerPolicies?: ProviderPolicy[];
  onRecordUsage?: (entry: ModelUsageEntry) => void;
}

function classifyIntentDeterministic(prompt: string): string {
  const l = prompt.toLowerCase();
  if (/cve-|ثغر|vulnerability|kev|patch/.test(l)) return "استخبارات الثغرات";
  if (/nmap|port|منفذ|شبك|firewall|drift/.test(l)) return "تحليل الشبكة";
  if (/code|كود|python|sql|js|php|cwe/.test(l)) return "مراجعة الكود";
  if (/log|سجل|ssh|sha|forensic|جنائي|حيازة/.test(l)) return "الجنائيات والسجلات";
  if (/mitre|threat|تهديد|ioc|malware/.test(l)) return "التهديدات الدفاعية";
  if (/report|تقرير|ملخص|تنفيذي/.test(l)) return "إعداد التقارير";
  return "تحليل أمني عام";
}

function detectCitationsAndQuality(
  reply: string,
  knownAssets: string[],
  knownCves: Set<string>
): {
  citations: string[];
  qualityWarning: string | null;
  confidenceLabel: "high" | "medium" | "low";
} {
  const citations: string[] = [];
  const lower = reply.toLowerCase();
  knownAssets.forEach((a) => {
    if (a && lower.includes(a.toLowerCase())) {
      citations.push(`أصل: ${a}`);
    }
  });
  const mentionedCves = reply.match(/CVE-\d{4}-\d{4,}/gi) ?? [];
  const unverifiedCves: string[] = [];
  const seenCve = new Set<string>();
  mentionedCves.forEach((raw) => {
    const up = raw.toUpperCase();
    if (seenCve.has(up)) return;
    seenCve.add(up);
    if (knownCves.has(up)) {
      citations.push(`CVE موثق: ${up}`);
    } else {
      unverifiedCves.push(up);
    }
  });

  const qualityWarning =
    unverifiedCves.length > 0
      ? `تنبيه جودة (Hallucination Guard): وردت معرّفات غير موجودة في لقطة KEV/Watchlist الحالية (${unverifiedCves.join(
          ", "
        )}) — تحقق منها من المصدر الرسمي.`
      : null;

  const confidenceLabel: "high" | "medium" | "low" =
    citations.length >= 2 && !qualityWarning
      ? "high"
      : citations.length >= 1 && !qualityWarning
      ? "medium"
      : "low";

  return { citations: citations.slice(0, 8), qualityWarning, confidenceLabel };
}

export function ConquerLiveChatView({
  emergencyStop,
  sessions,
  activeSessionId,
  onSelectSession,
  onCreateSession,
  onDeleteSession,
  onUpdateSession,
  pendingChatPrompt,
  onConsumePendingPrompt,
  assets,
  nmapHosts,
  evidences,
  codeReviews,
  findings,
  cachedVulns,
  watchlist,
  lastVulnSyncAt,
  onCreateTaskFromChat,
  onLogAudit,
  providerPolicies = [],
  onRecordUsage,
}: ConquerLiveChatViewProps) {
  const [input, setInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [includeContext, setIncludeContext] = useState(true);
  const [cloudConsent, setCloudConsent] = useState(true);
  const [attachedFile, setAttachedFile] = useState<{
    name: string;
    content: string;
    redactedCount: number;
  } | null>(null);
  const [streaming, setStreaming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listening, setListening] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const recognitionRef = useRef<{ stop: () => void } | null>(null);

  const activeSession =
    sessions.find((s) => s.id === activeSessionId) ?? sessions[0] ?? null;
  const activeProfile =
    CHAT_PROFILES.find((p) => p.id === activeSession?.profile) ??
    CHAT_PROFILES[0];
  const selectedBrain: BrainSelectionId =
    activeSession?.selectedBrain ?? "gemini";

  useEffect(() => {
    if (pendingChatPrompt) {
      setInput(pendingChatPrompt.text);
      onConsumePendingPrompt();
    }
  }, [pendingChatPrompt, onConsumePendingPrompt]);

  const filteredSessions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      (s) =>
        s.title.toLowerCase().includes(q) ||
        s.messages.some((m) => m.content.toLowerCase().includes(q))
    );
  }, [sessions, searchQuery]);

  const knownCves = useMemo(() => {
    const set = new Set<string>();
    cachedVulns.forEach((v) => set.add(v.cveId.toUpperCase()));
    watchlist.forEach((w) => set.add(w.cveId.toUpperCase()));
    return set;
  }, [cachedVulns, watchlist]);

  const knownAssets = useMemo(
    () => [
      ...assets.map((a) => a.value),
      ...nmapHosts.map((h) => h.ip),
    ],
    [assets, nmapHosts]
  );

  const buildContextSummary = () => {
    const lines = [
      `Assets (${assets.length}): ${assets
        .slice(0, 10)
        .map((a) => `${a.value}(${a.inScope ? "in" : "deny"})`)
        .join(", ")}`,
      `Nmap Hosts (${nmapHosts.length}): ${nmapHosts
        .slice(0, 8)
        .map(
          (h) =>
            `${h.ip}[${h.ports.map((p) => `${p.port}/${p.service}`).join(",")}]`
        )
        .join(" | ")}`,
      `HTTP Evidences (${evidences.length}): ${evidences
        .slice(0, 5)
        .map((e) => `${e.title}(${e.severity})`)
        .join(" | ")}`,
      `Code Reviews (${codeReviews.length}): ${codeReviews
        .slice(0, 5)
        .map((c) => `${c.language}:${c.findings.length}f`)
        .join(", ")}`,
      `Validated Findings (${findings.length}): ${findings
        .slice(0, 6)
        .map((f) => `${f.title}[${f.status}/${f.severity}]`)
        .join(" | ")}`,
      `Watchlist CVEs (${watchlist.length}): ${watchlist
        .slice(0, 10)
        .map((w) => `${w.cveId}(${w.product})`)
        .join(", ")}`,
      `CISA KEV Sync: ${lastVulnSyncAt ?? "not synced yet"} (${cachedVulns.length} cached)`,
    ];
    return lines.join("\n");
  };

  const handleFilePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const raw = String(reader.result ?? "").slice(0, 20000);
      const { redacted, count } = redactSecrets(raw);
      setAttachedFile({
        name: file.name,
        content: redacted,
        redactedCount: count,
      });
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  const handleToggleVoice = () => {
    if (listening && recognitionRef.current) {
      recognitionRef.current.stop();
      setListening(false);
      return;
    }
    const w = window as unknown as {
      SpeechRecognition?: new () => {
        lang: string;
        interimResults: boolean;
        onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void;
        onerror: () => void;
        onend: () => void;
        start: () => void;
        stop: () => void;
      };
      webkitSpeechRecognition?: new () => {
        lang: string;
        interimResults: boolean;
        onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void;
        onerror: () => void;
        onend: () => void;
        start: () => void;
        stop: () => void;
      };
    };
    const SR = w.SpeechRecognition ?? w.webkitSpeechRecognition;
    if (!SR) {
      setError("المتصفح الحالي لا يدعم الإدخال الصوتي SpeechRecognition.");
      return;
    }
    const rec = new SR();
    rec.lang = "ar-EG";
    rec.interimResults = false;
    rec.onresult = (ev) => {
      const t = ev.results?.[0]?.[0]?.transcript ?? "";
      if (t) setInput((prev) => `${prev ? `${prev} ` : ""}${t}`);
    };
    rec.onerror = () => setListening(false);
    rec.onend = () => setListening(false);
    recognitionRef.current = rec;
    setListening(true);
    rec.start();
  };

  const handleSpeak = (text: string) => {
    if (typeof window === "undefined" || !("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    const utt = new SpeechSynthesisUtterance(text.slice(0, 800));
    utt.lang = /[\u0600-\u06FF]/.test(text) ? "ar-SA" : "en-US";
    window.speechSynthesis.speak(utt);
  };

  const handleSend = async () => {
    if (emergencyStop || !input.trim() || !activeSession || streaming) return;
    setError(null);
    const trimmed = input.trim();
    const intent = classifyIntentDeterministic(trimmed);
    const userMsg: ChatMessageRecord = {
      id: `msg-u-${Date.now()}`,
      role: "user",
      content: trimmed,
      createdAt: new Date().toISOString(),
      intent,
      attachedFileName: attachedFile?.name ?? null,
    };
    const assistantId = `msg-a-${Date.now() + 1}`;
    const placeholderMsg: ChatMessageRecord = {
      id: assistantId,
      role: "assistant",
      content: "",
      createdAt: new Date().toISOString(),
      intent,
    };

    const currentHistory = [...activeSession.messages, userMsg];
    const fileToSend = attachedFile
      ? { name: attachedFile.name, content: attachedFile.content }
      : null;

    onUpdateSession(activeSession.id, (s) => ({
      ...s,
      title:
        s.messages.length === 0 ? trimmed.slice(0, 38) : s.title,
      updatedAt: new Date().toISOString(),
      messages: [...s.messages, userMsg, placeholderMsg],
    }));

    setInput("");
    setAttachedFile(null);
    setStreaming(true);

    const recordUsageHelper = (
      providerId: ModelProviderId,
      modelUsed: string,
      mode: ModelUsageEntry["mode"],
      promptText: string,
      outputText: string,
      latencyMs: number,
      fallbackFrom?: ModelProviderId
    ) => {
      if (!onRecordUsage) return;
      const cap = MODEL_CAPABILITY_REGISTRY.find((c) => c.id === providerId);
      const estIn = Math.max(1, Math.round(promptText.length / 4));
      const estOut = Math.max(1, Math.round(outputText.length / 4));
      const cost =
        ((estIn / 1000) * (cap?.costPer1kInputUsd ?? 0)) +
        ((estOut / 1000) * (cap?.costPer1kOutputUsd ?? 0));
      onRecordUsage({
        id: `usg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        providerId,
        modelUsed,
        mode,
        estInputTokens: estIn,
        estOutputTokens: estOut,
        estCostUsd: cost,
        latencyMs,
        fallbackFrom,
        timestamp: new Date().toISOString(),
      });
    };

    try {
      const startTs = Date.now();
      const sortedCloudOrder = [...providerPolicies]
        .filter((p) => p.enabled && p.id !== "local_v4")
        .sort((a, b) => a.priorityOrder - b.priorityOrder)
        .map((p) => p.id) as Array<"gemini" | "claude" | "openai" | "custom">;
      const fallbackOrder =
        sortedCloudOrder.length > 0
          ? sortedCloudOrder
          : (["gemini", "claude", "openai", "custom"] as Array<
              "gemini" | "claude" | "openai" | "custom"
            >);

      // Privacy Gate: check if context/file is attached without explicit consent
      const needsConsent = Boolean(includeContext || fileToSend);
      if (needsConsent && !cloudConsent) {
        throw new Error(
          "موقوف بسياسة الخصوصية: فعّل مربع الموافقة قبل إرسال سياق المختبر أو الملفات لمزود خارجي."
        );
      }

      // 1) AI COUNCIL MODE (#125, #126, #127)
      if (selectedBrain === "ai_council") {
        const res = await fetch("/api/conquer/models/council", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            prompt: trimmed,
            workspaceContext: includeContext ? buildContextSummary() : "",
            consentGiven: cloudConsent,
            enabledProviders: fallbackOrder,
          }),
        });
        const data = (await res.json()) as CouncilSynthesisResult & {
          error?: string;
        };
        if (!res.ok) {
          throw new Error(data.error ?? "تعذر تشغيل مجلس الذكاء AI Council.");
        }
        const combinedText = data.finalNote || "تم جمع ردود مجلس الذكاء بنجاح.";
        const okCount = data.responses.filter((r) => r.status === "ok").length;
        onUpdateSession(activeSession.id, (s) => ({
          ...s,
          updatedAt: new Date().toISOString(),
          messages: s.messages.map((m) =>
            m.id === assistantId
              ? {
                  ...m,
                  content: combinedText,
                  modelUsed: `AI Council (${okCount} أعضاء)`,
                  providerId: "gemini",
                  confidenceLabel: okCount >= 2 ? "medium" : "low",
                  councilResult: data,
                }
              : m
          ),
        }));
        recordUsageHelper(
          data.responses[0]?.providerId ?? "gemini",
          `AI Council (${data.modeLabel})`,
          "council",
          trimmed,
          data.responses.map((r) => r.answer).join(" "),
          Date.now() - startTs
        );
        onLogAudit({
          actor: "orchestrator",
          action: "ai_council_run",
          decision: "info",
          target: data.modeLabel,
          detail: `تشغيل مجلس الذكاء (${okCount} استجابات صالحة) · ${data.agreements.length} اتفاق / ${data.disagreements.length} اختلاف.`,
          source: "ConquerLiveChat",
        });
        return;
      }

      // 2) MULTI-MODEL GATEWAY (Claude, OpenAI, Custom, Auto Router, Local V4 fallback)
      if (selectedBrain !== "gemini") {
        const res = await fetch("/api/conquer/models/invoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            requestedProvider: selectedBrain,
            fallbackOrder,
            prompt: trimmed,
            profileFocus: activeProfile.systemFocus,
            thinkingLevel: activeProfile.thinkingLevel,
            workspaceContext: includeContext ? buildContextSummary() : "",
            fileContext: fileToSend,
            consentGiven: cloudConsent,
          }),
        });
        const data = (await res.json()) as {
          error?: string;
          answer?: string;
          providerId?: ModelProviderId;
          modelUsed?: string;
          latencyMs?: number;
          fallbackFrom?: ModelProviderId;
          fallbackNote?: string | null;
        };
        if (!res.ok) {
          throw new Error(data.error ?? "تعذر استدعاء بوابة تعدد النماذج.");
        }
        const replyText = data.answer ?? "";
        const qc = detectCitationsAndQuality(replyText, knownAssets, knownCves);
        onUpdateSession(activeSession.id, (s) => ({
          ...s,
          updatedAt: new Date().toISOString(),
          messages: s.messages.map((m) =>
            m.id === assistantId
              ? {
                  ...m,
                  content: replyText,
                  modelUsed: data.modelUsed ?? selectedBrain,
                  providerId: data.providerId ?? "gemini",
                  fallbackFrom: data.fallbackFrom,
                  citations: qc.citations,
                  qualityWarning: data.fallbackNote ?? qc.qualityWarning,
                  confidenceLabel: qc.confidenceLabel,
                }
              : m
          ),
        }));
        recordUsageHelper(
          data.providerId ?? "gemini",
          data.modelUsed ?? selectedBrain,
          data.fallbackFrom ? "fallback" : selectedBrain === "auto_router" ? "router" : "chat",
          trimmed,
          replyText,
          data.latencyMs ?? Date.now() - startTs,
          data.fallbackFrom
        );
        onLogAudit({
          actor: "worker",
          action: "multi_model_chat",
          decision: data.fallbackFrom ? "warn" : "info",
          target: data.modelUsed ?? selectedBrain,
          detail: data.fallbackNote ?? `استجابة مباشرة من ${data.providerId}`,
          source: "MultiModelGateway",
        });
        return;
      }

      // 3) FAST GEMINI SSE STREAMING (default)
      const res = await fetch("/api/conquer/chat/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          messages: currentHistory.map((m) => ({
            role: m.role,
            content: m.content,
          })),
          profileFocus: activeProfile.systemFocus,
          thinkingLevel: activeProfile.thinkingLevel,
          workspaceContext: includeContext ? buildContextSummary() : "",
          fileContext: fileToSend,
        }),
      });
      if (!res.ok) {
        const errJson = (await res.json().catch(() => ({}))) as {
          error?: string;
        };
        throw new Error(errJson.error ?? "تعذر تشغيل المحادثة الحية.");
      }

      const reader = res.body?.getReader();
      if (!reader) throw new Error("لم يتوفر بث SSE.");
      const decoder = new TextDecoder();
      let buffer = "";
      let accumulated = "";
      let modelUsed = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split("\n\n");
        buffer = parts.pop() ?? "";
        for (const chunk of parts) {
          const line = chunk.trim();
          if (!line.startsWith("data:")) continue;
          const payload = JSON.parse(line.slice(5).trim()) as {
            text?: string;
            done?: boolean;
            modelUsed?: string;
            error?: string;
          };
          if (payload.error) throw new Error(payload.error);
          if (payload.text) {
            accumulated += payload.text;
            const snap = accumulated;
            onUpdateSession(activeSession.id, (s) => ({
              ...s,
              messages: s.messages.map((m) =>
                m.id === assistantId ? { ...m, content: snap } : m
              ),
            }));
          }
          if (payload.done && payload.modelUsed) {
            modelUsed = payload.modelUsed;
          }
        }
      }

      const qc = detectCitationsAndQuality(accumulated, knownAssets, knownCves);
      onUpdateSession(activeSession.id, (s) => ({
        ...s,
        updatedAt: new Date().toISOString(),
        messages: s.messages.map((m) =>
          m.id === assistantId
            ? {
                ...m,
                content: accumulated,
                modelUsed: modelUsed || "gemini-helium",
                providerId: "gemini",
                citations: qc.citations,
                qualityWarning: qc.qualityWarning,
                confidenceLabel: qc.confidenceLabel,
              }
            : m
        ),
      }));
      recordUsageHelper(
        "gemini",
        modelUsed || "gemini-helium",
        "chat",
        trimmed,
        accumulated,
        Date.now() - startTs
      );
      onLogAudit({
        actor: "worker",
        action: "conquer_live_chat",
        decision: qc.qualityWarning ? "warn" : "info",
        target: intent,
        detail: `استجابة ببروفايل ${activeProfile.id} · ${qc.citations.length} استشهاد`,
        source: "ConquerLiveChat",
      });
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "خطأ أثناء الاتصال بالمحادثة.";
      setError(msg);
      onUpdateSession(activeSession.id, (s) => ({
        ...s,
        messages: s.messages.map((m) =>
          m.id === assistantId ? { ...m, content: `تعذر إكمال الرد: ${msg}` } : m
        ),
      }));
    } finally {
      setStreaming(false);
    }
  };

  const handleExportSession = (format: "md" | "json") => {
    if (!activeSession) return;
    const content =
      format === "json"
        ? JSON.stringify(activeSession, null, 2)
        : `# ${activeSession.title}\n\n- **Profile:** ${activeProfile.labelEn}\n- **Updated:** ${activeSession.updatedAt}\n\n` +
          activeSession.messages
            .map(
              (m) =>
                `### ${m.role === "user" ? "Operator" : "CYBER CONQUER 4"}\n${m.content}`
            )
            .join("\n\n---\n\n");
    const blob = new Blob([content], {
      type:
        format === "json"
          ? "application/json;charset=utf-8"
          : "text/markdown;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `conquer4-chat-${activeSession.id}.${format}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleConvertToTask = (msg: ChatMessageRecord) => {
    const firstLine = msg.content.split("\n")[0]?.replace(/[#*`]/g, "").trim() ?? "مهمة متابعة";
    onCreateTaskFromChat({
      id: `tsk-chat-${Date.now()}`,
      title: firstLine.slice(0, 72) || "مهمة من المحادثة",
      engine: msg.intent || "Live Chat",
      target: "Active Engagement",
      status: "queued",
      requiresApproval: true,
      createdAt: new Date().toISOString(),
      note: msg.content.slice(0, 240),
    });
    onLogAudit({
      actor: "human",
      action: "conversation_to_task",
      decision: "info",
      target: firstLine.slice(0, 32),
      detail: "تحويل رد من المحادثة إلى مهمة في طابور Task Queue.",
      source: "ConquerLiveChat",
    });
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
      {/* Left: Sessions Sidebar */}
      <aside className="xl:col-span-3 rounded-xl border border-[#232834] bg-[#0C0E13] p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-white">
            جلسات المحادثة ({sessions.length})
          </span>
          <button
            type="button"
            onClick={() => onCreateSession(activeProfile.id)}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-600 hover:bg-red-500 text-white text-[11px] font-medium cursor-pointer"
          >
            <MessageSquarePlus className="w-3.5 h-3.5" />
            <span>جديد</span>
          </button>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute right-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="بحث في المحادثات..."
            className="w-full rounded-lg border border-[#232834] bg-[#050608] pr-8 pl-2.5 py-1.5 text-[11px] text-white"
          />
        </div>

        <div className="space-y-1.5 max-h-[420px] overflow-y-auto">
          {filteredSessions.map((s) => (
            <div
              key={s.id}
              className={`flex items-center justify-between gap-1.5 px-2.5 py-2 rounded-lg border text-xs ${
                s.id === activeSession?.id
                  ? "bg-red-950/25 border-red-500/50 text-white"
                  : "bg-[#050608] border-[#232834] text-slate-300"
              }`}
            >
              <button
                type="button"
                onClick={() => onSelectSession(s.id)}
                className="flex-1 text-right truncate cursor-pointer"
              >
                <div className="truncate font-medium">{s.title}</div>
                <div className="text-[10px] text-slate-500 font-mono">
                  {s.messages.length} رسالة · {s.profile}
                </div>
              </button>
              {sessions.length > 1 && (
                <button
                  type="button"
                  onClick={() => onDeleteSession(s.id)}
                  className="text-slate-500 hover:text-red-400 cursor-pointer"
                  aria-label="حذف الجلسة"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>
      </aside>

      {/* Center: Live Chat Stream */}
      <section className="xl:col-span-6 rounded-xl border border-[#232834] bg-[#0C0E13] flex flex-col min-h-[560px]">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-[#232834] bg-[#0A0C10]">
          <select
            value={activeSession?.profile ?? "general"}
            onChange={(e) =>
              activeSession &&
              onUpdateSession(activeSession.id, (s) => ({
                ...s,
                profile: e.target.value as ChatProfileId,
              }))
            }
            className="rounded-lg border border-[#232834] bg-[#050608] px-2.5 py-1.5 text-xs text-white"
          >
            {CHAT_PROFILES.map((p) => (
              <option key={p.id} value={p.id}>
                {p.labelAr} ({p.thinkingLevel.toUpperCase()})
              </option>
            ))}
          </select>

          <div className="flex items-center gap-2 text-[11px]">
            <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={includeContext}
                onChange={(e) => setIncludeContext(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>حقن السياق</span>
            </label>
            <select
              value={selectedBrain}
              onChange={(e) =>
                activeSession &&
                onUpdateSession(activeSession.id, (s) => ({
                  ...s,
                  selectedBrain: e.target.value as BrainSelectionId,
                }))
              }
              aria-label="اختيار العقل أو مجلس الذكاء"
              className="rounded border border-cyan-500/40 bg-[#070b11] px-2 py-1 text-[11px] font-medium text-cyan-200 focus:outline-none cursor-pointer"
            >
              <option value="gemini">Gemini (بث حي)</option>
              <option value="ai_council">AI Council (مجلس الذكاء)</option>
              <option value="auto_router">Model Router (تلقائي)</option>
              <option value="claude">Claude (مفتاح خادم)</option>
              <option value="openai">OpenAI (مفتاح خادم)</option>
              <option value="custom">Custom HTTPS</option>
              <option value="local_v4">CONQUER V4 Local</option>
            </select>
            <button
              type="button"
              onClick={() => handleExportSession("md")}
              className="px-2 py-1 rounded border border-[#1f2b3c] text-slate-300 hover:border-cyan-500/40 cursor-pointer inline-flex items-center gap-1"
            >
              <Download className="w-3 h-3" />
              <span>MD</span>
            </button>
            <button
              type="button"
              onClick={() => handleExportSession("json")}
              className="px-2 py-1 rounded border border-[#1f2b3c] text-slate-300 hover:border-cyan-500/40 cursor-pointer"
            >
              JSON
            </button>
          </div>
        </div>

        {/* Messages */}
        <div className="flex-1 p-4 space-y-4 overflow-y-auto max-h-[420px]">
          {(!activeSession || activeSession.messages.length === 0) && (
            <div className="py-12 text-center space-y-2">
              <div className="font-cyber text-xs tracking-widest text-red-500" dir="ltr">
                CONQUER4 LIVE CHAT
              </div>
              <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                اسأل عن أصولك أو مخرجات Nmap أو ثغرات CISA KEV أو أرفق ملف سجل/كود
                للتحليل الدفاعي. تُراجع الردود تلقائياً للتأكد من الاستناد إلى المصادر.
              </p>
            </div>
          )}

          {activeSession?.messages.map((m) => (
            <div
              key={m.id}
              className={`rounded-lg border p-3.5 space-y-2 ${
                m.role === "user"
                  ? "bg-[#0A0C10] border-red-500/30 mr-6"
                  : "bg-[#050608] border-[#232834] ml-2"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-500">
                <span className="font-mono">
                  {m.role === "user" ? "OPERATOR" : "CYBER CONQUER 4"}
                  {m.modelUsed ? ` · ${m.modelUsed}` : ""}
                  {m.intent ? ` · ${m.intent}` : ""}
                  {m.attachedFileName ? ` · 📎 ${m.attachedFileName}` : ""}
                </span>
                {m.confidenceLabel && (
                  <span
                    className={`font-mono uppercase ${
                      m.confidenceLabel === "high"
                        ? "text-emerald-400"
                        : m.confidenceLabel === "medium"
                        ? "text-amber-400"
                        : "text-slate-400"
                    }`}
                  >
                    CONF: {m.confidenceLabel}
                  </span>
                )}
              </div>

              {m.role === "user" ? (
                <div className="text-xs text-slate-100 whitespace-pre-wrap leading-relaxed">
                  {m.content}
                </div>
              ) : m.councilResult ? (
                <div className="space-y-3">
                  <div className="rounded border border-cyan-500/40 bg-cyan-950/20 px-3 py-2 text-[11px] text-cyan-200 leading-relaxed">
                    {m.councilResult.modeNotice}
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                    {m.councilResult.responses.map((resp, idx) => (
                      <div
                        key={`${resp.providerId}-${idx}`}
                        className="rounded-lg border border-[#1f2b3c] bg-[#0d131d] p-3 space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-1 text-[10px]">
                          <span className="font-semibold text-white">
                            {resp.roleTitle}
                          </span>
                          <span className="font-mono text-slate-500 tabular-nums" dir="ltr">
                            {resp.latencyMs}ms
                          </span>
                        </div>
                        <div className="text-[10px] font-mono text-cyan-400 truncate" dir="ltr">
                          {resp.modelUsed}
                        </div>
                        {resp.status === "ok" ? (
                          <div className="text-[11px] text-slate-300 leading-relaxed max-h-40 overflow-y-auto">
                            <MarkdownViewer markdown={resp.answer} />
                          </div>
                        ) : (
                          <div className="text-[11px] text-red-400">
                            {resp.note}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px]">
                    <div className="rounded border border-emerald-500/30 bg-emerald-950/15 p-2.5 space-y-1">
                      <div className="font-semibold text-emerald-400">نقاط الاتفاق</div>
                      {m.councilResult.agreements.map((it, i) => (
                        <div key={i} className="text-slate-300 leading-relaxed">• {it}</div>
                      ))}
                    </div>
                    <div className="rounded border border-amber-500/30 bg-amber-950/15 p-2.5 space-y-1">
                      <div className="font-semibold text-amber-400">نقاط الاختلاف</div>
                      {m.councilResult.disagreements.map((it, i) => (
                        <div key={i} className="text-slate-300 leading-relaxed">• {it}</div>
                      ))}
                    </div>
                    <div className="rounded border border-red-500/30 bg-red-950/15 p-2.5 space-y-1">
                      <div className="font-semibold text-red-400">غير محسوم (يتطلب دليلاً)</div>
                      {m.councilResult.unresolved.map((it, i) => (
                        <div key={i} className="text-slate-300 leading-relaxed">• {it}</div>
                      ))}
                    </div>
                  </div>
                  {m.councilResult.finalNote && (
                    <div className="text-xs text-slate-200 leading-relaxed border-t border-[#1f2b3c] pt-2">
                      <strong className="text-white">خلاصة CONQUER: </strong>
                      {m.councilResult.finalNote}
                    </div>
                  )}
                  <div className="text-[10px] text-amber-300/90 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{m.councilResult.consensusWarning}</span>
                  </div>
                </div>
              ) : m.content ? (
                <MarkdownViewer markdown={m.content} />
              ) : (
                <div className="inline-flex items-center gap-2 text-xs text-slate-400">
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                  <span>
                    {selectedBrain === "ai_council"
                      ? "جاري استشارة أعضاء AI Council واستخراج الاتفاق والاختلاف..."
                      : "جاري التحليل..."}
                  </span>
                </div>
              )}

              {m.qualityWarning && (
                <div className="rounded border border-amber-500/40 bg-amber-950/30 px-2.5 py-1.5 text-[11px] text-amber-200 flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>{m.qualityWarning}</span>
                </div>
              )}

              {m.citations && m.citations.length > 0 && (
                <div className="text-[10px] text-emerald-300/90 font-mono flex flex-wrap gap-x-2 gap-y-1">
                  <CheckCircle2 className="w-3 h-3 inline shrink-0" />
                  {m.citations.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
              )}

              {m.role === "assistant" && m.content && (
                <div className="pt-2 border-t border-[#232834] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        activeSession &&
                        onUpdateSession(activeSession.id, (s) => ({
                          ...s,
                          messages: s.messages.map((x) =>
                            x.id === m.id ? { ...x, feedback: "up" } : x
                          ),
                        }))
                      }
                      className={`cursor-pointer ${
                        m.feedback === "up" ? "text-emerald-400" : "hover:text-white"
                      }`}
                      aria-label="مفيد"
                    >
                      <ThumbsUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        activeSession &&
                        onUpdateSession(activeSession.id, (s) => ({
                          ...s,
                          messages: s.messages.map((x) =>
                            x.id === m.id ? { ...x, feedback: "down" } : x
                          ),
                        }))
                      }
                      className={`cursor-pointer ${
                        m.feedback === "down" ? "text-red-400" : "hover:text-white"
                      }`}
                      aria-label="غير دقيق"
                    >
                      <ThumbsDown className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSpeak(m.content)}
                      className="hover:text-white cursor-pointer"
                      title="قراءة صوتية"
                    >
                      <Volume2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleConvertToTask(m)}
                    className="inline-flex items-center gap-1 text-red-400 hover:text-red-300 cursor-pointer"
                  >
                    <ListPlus className="w-3.5 h-3.5" />
                    <span>تحويل لمهمة</span>
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Composer */}
        <div className="p-3 border-t border-[#232834] bg-[#0A0C10] space-y-2">
          {error && <div className="text-[11px] text-red-400">{error}</div>}
          {(includeContext || attachedFile) && (
            <label className="inline-flex items-center gap-2 text-[11px] text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={cloudConsent}
                onChange={(e) => setCloudConsent(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>
                أوافق على إرسال السياق/الملف (بعد إخفاء الأسرار تلقائياً) إلى العقل المختار ({selectedBrain}).
              </span>
            </label>
          )}
          {attachedFile && (
            <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[#070b11] border border-[#1f2b3c] text-[11px] text-slate-300">
              <span>
                ملف مرفق: <strong className="font-mono">{attachedFile.name}</strong>{" "}
                ({attachedFile.redactedCount} سر مخفي تلقائياً)
              </span>
              <button
                type="button"
                onClick={() => setAttachedFile(null)}
                className="text-slate-500 hover:text-red-400 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <div className="flex items-end gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.log,.xml,.json,.yaml,.yml,.py,.js,.ts,.sh,.md,.csv"
              onChange={handleFilePick}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="p-2.5 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-300 cursor-pointer"
              title="إرفاق ملف نصي/سجل/كود"
            >
              <FileUp className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={handleToggleVoice}
              className={`p-2.5 rounded-lg border cursor-pointer ${
                listening
                  ? "border-red-500 bg-red-950/40 text-red-300"
                  : "border-[#232834] bg-[#050608] text-slate-300 hover:border-red-500/50"
              }`}
              title="إدخال صوتي"
            >
              {listening ? (
                <MicOff className="w-4 h-4" />
              ) : (
                <Mic className="w-4 h-4" />
              )}
            </button>
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void handleSend();
                }
              }}
              rows={2}
              placeholder={
                emergencyStop
                  ? "المحادثة متوقفة بسبب الإيقاف الطارئ (E-Stop)"
                  : "اكتب سؤالك الأمني أو الصق مقتطفاً (Enter للإرسال)..."
              }
              className="flex-1 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60 resize-none"
            />
            <button
              type="button"
              onClick={() => void handleSend()}
              disabled={streaming || emergencyStop || !input.trim()}
              className="p-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-500 text-white cursor-pointer"
              aria-label="إرسال"
            >
              {streaming ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Send className="w-4 h-4" />
              )}
            </button>
          </div>
        </div>
      </section>

      {/* Right: Live Intelligence Panel */}
      <aside className="xl:col-span-3 rounded-xl border border-[#232834] bg-[#0C0E13] p-4 space-y-4">
        <h3 className="text-xs font-semibold text-white border-b border-[#232834] pb-2.5">
          لوحة الاستخبارات الحية (Live Context)
        </h3>
        <div className="space-y-2.5 text-xs">
          <div className="flex items-center justify-between text-slate-300">
            <span>الأصول المسجلة</span>
            <span className="font-mono text-white tabular-nums">{assets.length}</span>
          </div>
          <div className="flex items-center justify-between text-slate-300">
            <span>مضيفات Nmap</span>
            <span className="font-mono text-white tabular-nums">{nmapHosts.length}</span>
          </div>
          <div className="flex items-center justify-between text-slate-300">
            <span>النتائج قيد التحقق</span>
            <span className="font-mono text-white tabular-nums">{findings.length}</span>
          </div>
          <div className="flex items-center justify-between text-slate-300">
            <span>قائمة مراقبة CVE</span>
            <span className="font-mono text-red-400 tabular-nums">{watchlist.length}</span>
          </div>
        </div>

        <div className="pt-3 border-t border-[#232834] space-y-1.5">
          <div className="text-[11px] text-slate-400">حداثة بيانات الثغرات</div>
          <div
            className="text-[11px] font-mono text-slate-200"
            dir="ltr"
          >
            {lastVulnSyncAt
              ? `KEV · ${lastVulnSyncAt.slice(0, 16).replace("T", " ")} UTC`
              : "لم تتم المزامنة بعد"}
          </div>
        </div>

        <div className="pt-3 border-t border-[#232834] space-y-1.5">
          <div className="text-[11px] text-slate-400">البروفايل النشط</div>
          <div className="text-xs text-white font-semibold">{activeProfile.labelAr}</div>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            {activeProfile.systemFocus}
          </p>
        </div>
      </aside>
    </div>
  );
}
