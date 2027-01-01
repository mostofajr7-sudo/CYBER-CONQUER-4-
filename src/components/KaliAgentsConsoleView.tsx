import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Copy,
  Download,
  FolderOpen,
  GitCompareArrows,
  Loader2,
  Play,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import type { AuditLogEntry, ParsedYamlScope } from "../types/conquer";
import type { PentestFinding } from "../types/pentest";
import {
  buildBugBountyMarkdownReport,
  computeScanDiff,
  parseBulkReportFile,
  type BulkImportFileResult,
  type ScanDiffResult,
} from "../utils/bulkAndDiff";
import { evaluateIndependentScope } from "../utils/securityGuards";
import { deduplicateFindingsBySha256 } from "../utils/unifiedFindings";

interface KaliAgentsConsoleViewProps {
  parsedScope: ParsedYamlScope;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  onImportFindingsToSuite?: (findings: PentestFinding[]) => void;
}

interface InboxFileMeta {
  name: string;
  sizeBytes: number;
  modifiedAt: string;
  detectedTool: string;
}

interface PipelineLogLine {
  id: string;
  ts: string;
  tag: "SCOPE" | "INBOX" | "PARSE" | "REDACT" | "SHA-256" | "DIFF" | "RECON-01" | "TRIAGE-02" | "LOCATOR-03" | "API" | "ERROR";
  text: string;
}

interface PipelineAnalysisResponse {
  mode: "gemini_api" | "deterministic_fallback";
  modelUsed: string;
  notice: string;
  reconAgent: { title: string; summary: string };
  triageAgent: { title: string; summary: string };
  locatorAgent: { title: string; summary: string };
  hotspots: Array<{
    location: string;
    severity: string;
    issue: string;
    reference: string;
    action: string;
  }>;
}

const LAB_SAMPLE_BUNDLE: Array<{ name: string; content: string }> = [
  {
    name: "nmap-lab.xml",
    content: `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.10.10"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="4.17"/></port>
    </ports>
  </host>
</nmaprun>`,
  },
  {
    name: "nuclei-lab.jsonl",
    content: `{"template-id":"http-missing-security-headers","info":{"name":"Missing Content-Security-Policy Header","severity":"low","description":"Target response lacks a strict CSP header.","classification":{"cwe-id":["CWE-693"]}},"matched-at":"https://app.lab.internal","type":"http"}
{"template-id":"exposed-git-config","info":{"name":"Exposed .git/config File","severity":"high","description":"Git metadata appears readable on web root.","classification":{"cwe-id":["CWE-538"]}},"matched-at":"https://app.lab.internal/.git/config","type":"http"}`,
  },
  {
    name: "ffuf-lab.json",
    content: JSON.stringify({
      results: [
        { url: "https://app.lab.internal/.env", status: 200, length: 320 },
        { url: "https://app.lab.internal/api/health", status: 200, length: 185 },
      ],
    }),
  },
  {
    name: "sqlmap-lab.txt",
    content: `URL: https://app.lab.internal/item?id=5
Parameter: id (GET)
Type: boolean-based blind
Payload: id=5 UNION ALL SELECT password FROM users`,
  },
];

const BASELINE_STORAGE_KEY = "conquer4_ops_baseline_v1";

function nowClock(): string {
  return new Date().toTimeString().slice(0, 8);
}

function tagClass(tag: PipelineLogLine["tag"]): string {
  switch (tag) {
    case "SCOPE":
      return "text-emerald-400";
    case "RECON-01":
      return "text-cyan-400";
    case "TRIAGE-02":
      return "text-amber-400";
    case "LOCATOR-03":
      return "text-red-400";
    case "API":
      return "text-violet-300";
    case "ERROR":
      return "text-red-500";
    case "REDACT":
      return "text-pink-400";
    case "SHA-256":
      return "text-sky-300";
    default:
      return "text-slate-300";
  }
}

export function KaliAgentsConsoleView({
  parsedScope,
  onLogAudit,
  onImportFindingsToSuite,
}: KaliAgentsConsoleViewProps) {
  const [targetScope, setTargetScope] = useState("192.168.10.10");
  const [queuedFiles, setQueuedFiles] = useState<Array<{ name: string; content: string; source: "upload" | "inbox" | "sample" }>>([]);
  const [inboxFiles, setInboxFiles] = useState<InboxFileMeta[]>([]);
  const [inboxDir, setInboxDir] = useState(".conquer-inbox/");
  const [loadingInbox, setLoadingInbox] = useState(false);

  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<PipelineLogLine[]>([
    {
      id: "init-1",
      ts: nowClock(),
      tag: "SCOPE",
      text: "CYBER CONQUER 4 — Kali-Style 3-Agent Defensive Console ready. Import reports or load the lab pack, then launch.",
    },
  ]);
  const [services, setServices] = useState<BulkImportFileResult["discoveredServices"]>([]);
  const [findings, setFindings] = useState<PentestFinding[]>([]);
  const [diff, setDiff] = useState<ScanDiffResult | null>(null);
  const [analysis, setAnalysis] = useState<PipelineAnalysisResponse | null>(null);
  const [useAiApi, setUseAiApi] = useState(true);
  const [resultTab, setResultTab] = useState<"services" | "findings" | "diff" | "report">("findings");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const termEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const pushLog = useCallback((tag: PipelineLogLine["tag"], text: string) => {
    setLogs((prev) => [
      ...prev.slice(-140),
      { id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, ts: nowClock(), tag, text },
    ]);
  }, []);

  useEffect(() => {
    termEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [logs]);

  const refreshInbox = useCallback(async () => {
    setLoadingInbox(true);
    try {
      const res = await fetch("/api/conquer/inbox/files");
      const json = (await res.json()) as { directory?: string; files?: InboxFileMeta[] };
      if (res.ok) {
        setInboxDir(json.directory ?? ".conquer-inbox/");
        setInboxFiles(json.files ?? []);
      }
    } catch {
      // Keep UI responsive if endpoint unavailable
    } finally {
      setLoadingInbox(false);
    }
  }, []);

  useEffect(() => {
    void refreshInbox();
  }, [refreshInbox]);

  const scopeCheck = useMemo(
    () => evaluateIndependentScope(targetScope.trim(), parsedScope),
    [targetScope, parsedScope]
  );

  const handleLoadInbox = async () => {
    pushLog("INBOX", `Scanning watch folder ${inboxDir} ...`);
    try {
      const res = await fetch("/api/conquer/inbox/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const json = (await res.json()) as {
        ingestedCount?: number;
        files?: Array<{ name: string; content: string }>;
        error?: string;
      };
      if (!res.ok) throw new Error(json.error ?? "تعذر الاستيراد من .conquer-inbox");
      const list = (json.files ?? []).map((f) => ({
        name: f.name,
        content: f.content,
        source: "inbox" as const,
      }));
      if (list.length === 0) {
        pushLog("INBOX", `No report files found in ${inboxDir}. Drop XML/JSONL/JSON/TXT files there on Kali Linux.`);
      } else {
        setQueuedFiles((prev) => [...prev, ...list]);
        pushLog("INBOX", `Queued ${list.length} report file(s) from ${inboxDir}.`);
      }
    } catch (err: unknown) {
      pushLog("ERROR", err instanceof Error ? err.message : "Failed to read .conquer-inbox");
    }
  };

  const readBrowserFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const loaded: Array<{ name: string; content: string; source: "upload" }> = [];
    for (const file of Array.from(fileList).slice(0, 15)) {
      if (file.size > 1024 * 1024) {
        pushLog("ERROR", `Skipped ${file.name} (> 1 MB limit).`);
        continue;
      }
      const content = await file.text();
      loaded.push({ name: file.name, content, source: "upload" });
    }
    if (loaded.length > 0) {
      setQueuedFiles((prev) => [...prev, ...loaded]);
      pushLog("PARSE", `Added ${loaded.length} uploaded file(s) to queue.`);
    }
  };

  const handleLoadLabBundle = () => {
    setQueuedFiles(
      LAB_SAMPLE_BUNDLE.map((b) => ({ name: b.name, content: b.content, source: "sample" as const }))
    );
    pushLog("PARSE", `Loaded ${LAB_SAMPLE_BUNDLE.length} sample lab reports (nmap, nuclei, ffuf, sqlmap).`);
  };

  const handleRunAutomaticPipeline = async () => {
    if (running) return;
    if (!scopeCheck.allowed) {
      pushLog("ERROR", `Scope Guard BLOCKED target "${targetScope}": ${scopeCheck.reason}`);
      return;
    }

    const activeQueue =
      queuedFiles.length > 0
        ? queuedFiles
        : LAB_SAMPLE_BUNDLE.map((b) => ({ name: b.name, content: b.content, source: "sample" as const }));

    if (queuedFiles.length === 0) {
      setQueuedFiles(activeQueue);
      pushLog("INBOX", "Queue was empty — loaded authorized lab sample bundle automatically.");
    }

    setRunning(true);
    pushLog("SCOPE", `Scope Gate ALLOWED "${targetScope}" (${scopeCheck.reason}). Starting 3-agent defensive pipeline...`);

    try {
      const allServices: BulkImportFileResult["discoveredServices"] = [];
      let rawFindings: PentestFinding[] = [];
      let totalRedacted = 0;

      for (const qf of activeQueue) {
        const res = await parseBulkReportFile(qf.name, qf.content, targetScope.trim());
        allServices.push(...res.discoveredServices);
        rawFindings.push(...res.findings);
        totalRedacted += res.redactedCount;
        pushLog(
          "PARSE",
          `[${res.detectedTool.toUpperCase()}] ${qf.name} -> ${res.findings.length} finding(s), ${res.discoveredServices.length} service(s).`
        );
      }

      if (totalRedacted > 0) {
        pushLog("REDACT", `Scrubbed ${totalRedacted} sensitive secret/payload fragment(s) automatically.`);
      }

      const { uniqueNew, duplicatesSkipped } = await deduplicateFindingsBySha256(rawFindings, []);
      pushLog(
        "SHA-256",
        `Deduplication complete: ${uniqueNew.length} unique findings, ${duplicatesSkipped} duplicate(s) skipped.`
      );

      // Load previous baseline from localStorage for Scan Diff & Retest
      let baseline: PentestFinding[] = [];
      try {
        const saved = localStorage.getItem(BASELINE_STORAGE_KEY);
        if (saved) baseline = JSON.parse(saved) as PentestFinding[];
      } catch {
        baseline = [];
      }
      const computedDiff = computeScanDiff(uniqueNew, baseline);
      pushLog(
        "DIFF",
        `Baseline compare: +${computedDiff.newFindings.length} new | ${computedDiff.persistentFindings.length} persistent | ${computedDiff.resolvedFindings.length} resolved.`
      );

      setServices(allServices);
      setFindings(uniqueNew);
      setDiff(computedDiff);

      pushLog("RECON-01", `Mapping ${allServices.length} exposed service(s) across ${targetScope}...`);
      pushLog("TRIAGE-02", `Prioritizing ${uniqueNew.length} deduplicated finding(s)...`);
      pushLog("LOCATOR-03", "Pinpointing exact asset/path/parameter locations & calling analysis API...");

      const apiRes = await fetch("/api/conquer/pipeline/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetScope: targetScope.trim(),
          services: allServices,
          findings: uniqueNew.map((f) => ({
            title: f.title,
            target: f.target,
            severity: f.severity,
            adapterId: f.adapterId,
            cwe: f.cwe,
            cve: f.cve,
            templateId: f.templateId,
            summary: f.summary,
          })),
          diffSummary: {
            newCount: computedDiff.newFindings.length,
            persistentCount: computedDiff.persistentFindings.length,
            resolvedCount: computedDiff.resolvedFindings.length,
          },
          useAiApi,
        }),
      });

      const apiJson = (await apiRes.json()) as PipelineAnalysisResponse;
      setAnalysis(apiJson);

      pushLog(
        "API",
        apiJson.mode === "gemini_api"
          ? `LIVE Gemini API (${apiJson.modelUsed}) completed 3-agent synthesis.`
          : `Fallback engine (${apiJson.modelUsed}) completed evidence-only synthesis.`
      );
      pushLog("RECON-01", apiJson.reconAgent.summary);
      pushLog("TRIAGE-02", apiJson.triageAgent.summary);
      pushLog("LOCATOR-03", apiJson.locatorAgent.summary);

      // Save current snapshot as next baseline for future diffs
      try {
        localStorage.setItem(BASELINE_STORAGE_KEY, JSON.stringify(uniqueNew.slice(0, 120)));
      } catch {
        // Ignore storage quota errors
      }

      if (onImportFindingsToSuite && uniqueNew.length > 0) {
        onImportFindingsToSuite(uniqueNew);
      }

      onLogAudit({
        actor: "human",
        action: "run_3_agent_defensive_console",
        decision: "allow",
        target: targetScope.trim(),
        detail: `${uniqueNew.length} نتيجة فريدة، ${allServices.length} خدمة، وضع التحليل: ${apiJson.mode}.`,
        source: "KaliAgentsConsole",
      });
    } catch (err: unknown) {
      pushLog("ERROR", err instanceof Error ? err.message : "Pipeline execution failed.");
    } finally {
      setRunning(false);
    }
  };

  const bugBountyMarkdown = useMemo(() => {
    return buildBugBountyMarkdownReport({
      targetScope: targetScope.trim() || "authorized-lab",
      findings,
      diff,
      agentNotes: {
        reconSummary: analysis?.reconAgent.summary ?? "Pending run.",
        triageSummary: analysis?.triageAgent.summary ?? "Pending run.",
        locatorSummary: analysis?.locatorAgent.summary ?? "Pending run.",
      },
    });
  }, [targetScope, findings, diff, analysis]);

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 2000);
  };

  const downloadReport = () => {
    const blob = new Blob([bugBountyMarkdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `conquer4-bugbounty-${Date.now()}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Header Control Bar */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="font-cyber text-[11px] tracking-[0.2em] text-cyan-400" dir="ltr">
              KALI-STYLE 3-AGENT CONSOLE · WATCH FOLDER · SCAN DIFF
            </div>
            <h1 className="text-xl font-bold text-white">
              غرفة العمليات التلقائية والوكلاء الثلاثة
            </h1>
            <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
              تستورد ملفات التقارير دفعة واحدة أو من مجلد <span className="font-mono text-cyan-300" dir="ltr">{inboxDir}</span> على Kali Linux، وتشغّل 3 وكلاء تحليل دفاعي عبر الـ API مع مخرجات شبيهة بطرفية Kali وإزالة التكرار ببصمة <strong>SHA-256</strong> ومقارنة خط الأساس (Diff) وتوليد تقرير Bug Bounty جاهز. لا تُطلق هذه الشاشة أي هجوم نشط على أهداف خارجية.
            </p>
          </div>

          <button
            type="button"
            onClick={() => void handleRunAutomaticPipeline()}
            disabled={running}
            className="inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white text-sm font-bold whitespace-nowrap cursor-pointer shrink-0"
          >
            {running ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            <span>تشغيل الوكلاء الثلاثة تلقائياً</span>
          </button>
        </div>

        {/* Scope Input + API Toggle */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 pt-2 border-t border-[#1f2b3c] text-xs items-center">
          <div className="lg:col-span-6 flex items-center gap-2">
            <span className="text-slate-300 whitespace-nowrap">النطاق المصرّح به:</span>
            <input
              dir="ltr"
              value={targetScope}
              onChange={(e) => setTargetScope(e.target.value)}
              placeholder="192.168.10.10 or app.lab.internal"
              className="flex-1 rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 font-mono text-white focus:outline-none focus:border-cyan-500/60"
            />
          </div>
          <div className="lg:col-span-3 flex items-center gap-2">
            <ShieldCheck className={`w-4 h-4 shrink-0 ${scopeCheck.allowed ? "text-emerald-400" : "text-red-400"}`} />
            <span className={scopeCheck.allowed ? "text-emerald-300 font-semibold" : "text-red-300 font-semibold"}>
              {scopeCheck.allowed ? "مسموح في Scope Gate" : "محجوب (خارج النطاق)"}
            </span>
          </div>
          <label className="lg:col-span-3 flex items-center justify-end gap-2 cursor-pointer text-slate-300">
            <input
              type="checkbox"
              checked={useAiApi}
              onChange={(e) => setUseAiApi(e.target.checked)}
              className="accent-cyan-500"
            />
            <span>استخدام Gemini API للتحليل</span>
          </label>
        </div>
      </section>

      {/* Bulk Import & Watch Folder Deck */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            void readBrowserFiles(e.dataTransfer.files);
          }}
          className={`lg:col-span-6 rounded-xl border-2 border-dashed p-5 flex flex-col items-center justify-center text-center space-y-2 transition-colors ${
            isDragging
              ? "border-cyan-400 bg-cyan-950/25"
              : "border-[#1f2b3c] bg-[#0d131d]"
          }`}
        >
          <Upload className="w-6 h-6 text-cyan-400" />
          <div className="text-sm font-bold text-white">اسحب وأفلت عدة ملفات تقارير دفعة واحدة</div>
          <div className="text-[11px] text-slate-400" dir="ltr">
            Nmap XML/TXT · Nuclei JSONL · FFUF JSON · SQLmap · Hydra · Metasploit
          </div>
          <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".xml,.jsonl,.json,.txt,.log"
              onChange={(e) => void readBrowserFiles(e.target.files)}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-3 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-900/40 text-xs text-cyan-200 font-semibold cursor-pointer"
            >
              اختيار ملفات
            </button>
            <button
              type="button"
              onClick={handleLoadLabBundle}
              className="px-3 py-1.5 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-amber-500/50 text-xs text-amber-300 font-semibold cursor-pointer"
            >
              تحميل حزمة مختبر جاهزة (4 أدوات)
            </button>
          </div>
        </div>

        <div className="lg:col-span-6 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 flex flex-col justify-between space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <FolderOpen className="w-4 h-4 text-emerald-400" />
              <span>مجلد المراقبة المحلي ({inboxDir})</span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void refreshInbox()}
                className="p-1.5 rounded border border-[#1f2b3c] bg-[#070b11] text-slate-300 hover:border-cyan-500/40 cursor-pointer"
                aria-label="تحديث مجلد المراقبة"
              >
                {loadingInbox ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
              </button>
              <button
                type="button"
                onClick={() => void handleLoadInbox()}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 text-xs font-bold cursor-pointer"
              >
                استيراد من المجلد
              </button>
            </div>
          </div>

          <div className="text-[11px] text-slate-400 leading-relaxed">
            على Kali Linux: احفظ مخرجات تقاريرك داخل <span className="font-mono text-emerald-300" dir="ltr">{inboxDir}</span> ثم اضغط «استيراد من المجلد». الملفات المرصودة حالياً: <strong>{inboxFiles.length}</strong> · الملفات في الطابور: <strong>{queuedFiles.length}</strong>
          </div>

          {queuedFiles.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1 border-t border-[#1f2b3c]/70">
              {queuedFiles.slice(0, 8).map((f, i) => (
                <span key={`${f.name}-${i}`} className="font-mono text-[10px] text-cyan-300 bg-[#070b11] border border-[#1f2b3c] px-2 py-0.5 rounded" dir="ltr">
                  {f.name}
                </span>
              ))}
              <button
                type="button"
                onClick={() => setQueuedFiles([])}
                className="text-[11px] text-red-400 hover:text-red-300 inline-flex items-center gap-1 mr-auto cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
                مسح الطابور
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Kali-Style Terminal Stream */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#05080d] overflow-hidden">
        <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#1f2b3c] bg-[#0b1018]">
          <div className="flex items-center gap-2 font-mono text-xs text-slate-200" dir="ltr">
            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
            <span>mostafa@conquer4:~/ops-console$</span>
            {running && <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() =>
                copyText(
                  "logs",
                  logs.map((l) => `[${l.ts}] [${l.tag}] ${l.text}`).join("\n")
                )
              }
              className="text-[11px] text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
            >
              {copiedKey === "logs" ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>نسخ السجل</span>
            </button>
          </div>
        </div>
        <div className="p-4 max-h-60 overflow-y-auto font-mono text-[11px] space-y-1.5 leading-relaxed" dir="ltr">
          {logs.map((l) => (
            <div key={l.id} className="flex gap-2">
              <span className="text-slate-600 shrink-0">[{l.ts}]</span>
              <span className={`font-bold shrink-0 w-24 ${tagClass(l.tag)}`}>[{l.tag}]</span>
              <span className="text-slate-200 break-words">{l.text}</span>
            </div>
          ))}
          <div ref={termEndRef} />
        </div>
      </section>

      {/* 3 Agents Cards */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          {
            id: "RECON-01",
            accent: "text-cyan-400 border-cyan-500/30",
            title: analysis?.reconAgent.title ?? "وكيل الاستطلاع وحصر الأصول (RECON-01)",
            summary: analysis?.reconAgent.summary ?? "بانتظار تشغيل المهمة التلقائية لتحليل الخدمات والمنافذ والأصول.",
          },
          {
            id: "TRIAGE-02",
            accent: "text-amber-400 border-amber-500/30",
            title: analysis?.triageAgent.title ?? "وكيل فحص ومقارنة الثغرات (TRIAGE-02)",
            summary: analysis?.triageAgent.summary ?? "ينفّذ إزالة التكرار ببصمة SHA-256 ومقارنة الفحص الجديد بخط الأساس.",
          },
          {
            id: "LOCATOR-03",
            accent: "text-red-400 border-red-500/30",
            title: analysis?.locatorAgent.title ?? "وكيل تحديد موقع الخلل والتقارير (LOCATOR-03)",
            summary: analysis?.locatorAgent.summary ?? "يحدّد موقع كل ثغرة ويجهّز تقرير Bug Bounty قابل للطباعة أو النسخ.",
          },
        ].map((agent) => (
          <article key={agent.id} className={`rounded-xl border bg-[#0d131d] p-4 space-y-2 ${agent.accent}`}>
            <div className="flex items-center justify-between">
              <span className="font-mono text-[10px] font-bold tracking-wider" dir="ltr">{agent.id}</span>
              <Bot className="w-4 h-4" />
            </div>
            <h3 className="text-xs font-bold text-white">{agent.title}</h3>
            <p className="text-[11px] text-slate-300 leading-relaxed">{agent.summary}</p>
          </article>
        ))}
      </section>

      {analysis && (
        <div
          className={`rounded-xl border px-4 py-2.5 text-xs flex items-center gap-2 ${
            analysis.mode === "gemini_api"
              ? "border-emerald-500/40 bg-emerald-950/20 text-emerald-200"
              : "border-amber-500/35 bg-amber-950/20 text-amber-100"
          }`}
        >
          {analysis.mode === "gemini_api" ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          )}
          <span>{analysis.notice}</span>
        </div>
      )}

      {/* Results Sub-Tabs */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2b3c] pb-3">
          <div className="flex flex-wrap gap-2 text-xs">
            {[
              { id: "findings" as const, label: `مواقع الثغرات (${findings.length})` },
              { id: "services" as const, label: `الخدمات والمنافذ (${services.length})` },
              { id: "diff" as const, label: "مقارنة الفحوصات (Diff)" },
              { id: "report" as const, label: "تقرير Bug Bounty" },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setResultTab(t.id)}
                className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                  resultTab === t.id
                    ? "bg-cyan-600 text-slate-950"
                    : "bg-[#070b11] text-slate-300 border border-[#1f2b3c] hover:border-cyan-500/40"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {resultTab === "report" && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => copyText("report", bugBountyMarkdown)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/30 text-xs text-cyan-200 cursor-pointer"
              >
                {copiedKey === "report" ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>نسخ Markdown</span>
              </button>
              <button
                type="button"
                onClick={downloadReport}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-xs text-white font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>تنزيل التقرير</span>
              </button>
            </div>
          )}
        </div>

        {resultTab === "findings" && (
          <div className="overflow-x-auto">
            {findings.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                اضغط «تشغيل الوكلاء الثلاثة تلقائياً» لعرض النتائج وتحديد مواقعها.
              </div>
            ) : (
              <table className="w-full text-xs text-right border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2b3c] text-slate-400">
                    <th className="py-2 px-3">الخطورة</th>
                    <th className="py-2 px-3">العنوان</th>
                    <th className="py-2 px-3">موقع الخلل (الأصل / المسار)</th>
                    <th className="py-2 px-3">الأداة والمرجع</th>
                    <th className="py-2 px-3">SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} className="border-b border-[#1f2b3c]/60 hover:bg-white/[0.02]">
                      <td className="py-2.5 px-3 font-mono font-bold uppercase text-amber-300" dir="ltr">
                        {f.severity}
                      </td>
                      <td className="py-2.5 px-3 text-white font-semibold">{f.title}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-cyan-300" dir="ltr">
                        {f.target}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300" dir="ltr">
                        {f.adapterId} · {f.cve ?? f.cwe ?? f.templateId ?? "-"}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[10px] text-slate-500" dir="ltr">
                        {f.fingerprintSha256?.slice(0, 12) ?? "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {resultTab === "services" && (
          <div className="overflow-x-auto">
            {services.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                لا توجد خدمات Nmap مستوردة في هذه الجولة.
              </div>
            ) : (
              <table className="w-full text-xs text-right border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2b3c] text-slate-400">
                    <th className="py-2 px-3">المضيف</th>
                    <th className="py-2 px-3">المنفذ</th>
                    <th className="py-2 px-3">الخدمة</th>
                    <th className="py-2 px-3">الإصدار</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((s, idx) => (
                    <tr key={`${s.host}-${s.port}-${idx}`} className="border-b border-[#1f2b3c]/60">
                      <td className="py-2 px-3 font-mono text-cyan-300" dir="ltr">{s.host}</td>
                      <td className="py-2 px-3 font-mono text-emerald-300" dir="ltr">{s.port}/{s.protocol}</td>
                      <td className="py-2 px-3 font-semibold text-white">{s.service}</td>
                      <td className="py-2 px-3 font-mono text-slate-400" dir="ltr">{s.version}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {resultTab === "diff" && (
          <div className="space-y-3 text-xs">
            <div className="flex items-center gap-2 text-slate-300">
              <GitCompareArrows className="w-4 h-4 text-cyan-400" />
              <span>يقارن آخر تشغيل تلقائي بخط الأساس المحفوظ محلياً لتتبع إعادة الاختبار (Retest).</span>
            </div>
            {diff ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="rounded-lg border border-red-500/35 bg-red-950/20 p-3">
                  <div className="font-bold text-red-300">جديدة ({diff.newFindings.length})</div>
                  <div className="text-[11px] text-slate-300 mt-1 space-y-1">
                    {diff.newFindings.length === 0 ? "لا توجد ثغرات جديدة." : diff.newFindings.slice(0, 5).map((f) => <div key={f.id}>• {f.title}</div>)}
                  </div>
                </div>
                <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3">
                  <div className="font-bold text-amber-300">مستمرة ({diff.persistentFindings.length})</div>
                  <div className="text-[11px] text-slate-300 mt-1 space-y-1">
                    {diff.persistentFindings.length === 0 ? "لا توجد عناصر مستمرة." : diff.persistentFindings.slice(0, 5).map((f) => <div key={f.id}>• {f.title}</div>)}
                  </div>
                </div>
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 p-3">
                  <div className="font-bold text-emerald-300">تمت معالجتها ({diff.resolvedFindings.length})</div>
                  <div className="text-[11px] text-slate-300 mt-1 space-y-1">
                    {diff.resolvedFindings.length === 0 ? "لا توجد عناصر مُغلقة مقارنة بالسابق." : diff.resolvedFindings.slice(0, 5).map((f) => <div key={f.id}>• {f.title}</div>)}
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-6 text-center text-slate-500">شغّل التحليل مرة أولى ثم أعد التشغيل بملفات محدثة لرؤية الفرق.</div>
            )}
          </div>
        )}

        {resultTab === "report" && (
          <pre
            dir="ltr"
            className="rounded-lg border border-[#1f2b3c] bg-[#070b11] p-4 max-h-80 overflow-auto font-mono text-[11px] text-slate-200 whitespace-pre-wrap"
          >
            {bugBountyMarkdown}
          </pre>
        )}
      </section>
    </div>
  );
}
