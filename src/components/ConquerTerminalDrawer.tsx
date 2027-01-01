import { useEffect, useMemo, useRef, useState } from "react";
import {
  Maximize2,
  Minimize2,
  Terminal as TerminalIcon,
  Trash2,
  X,
} from "lucide-react";
import { PENTEST_ADAPTER_LIST } from "../adapters/registry";
import { MASTER_CAPABILITY_CATALOG_143 } from "../data/masterCatalog143";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  NmapHostRecord,
  ParsedYamlScope,
  ThreatAnalysisRecord,
} from "../types/conquer";
import type { AssetNode, HttpEvidence } from "../types/artex";
import type { ValidatedFinding, VulnRecord, WatchlistItem } from "../types/expansion";
import type {
  PentestAssessmentRecord,
  PentestEvidenceRecord,
  PentestFinding,
} from "../types/pentest";
import { evaluateIndependentScope } from "../utils/securityGuards";
import type { FrontFaceDestination } from "./ConquerFrontFace";

interface TerminalLine {
  id: string;
  kind: "cmd" | "info" | "ok" | "warn" | "error" | "banner" | "muted";
  text: string;
}

export interface ConquerTerminalDrawerProps {
  open: boolean;
  onClose: () => void;
  emergencyStop: boolean;
  parsedScope: ParsedYamlScope;
  scopeYaml: string;
  assets: AssetNode[];
  nmapHosts: NmapHostRecord[];
  codeReviews: CodeReviewRecord[];
  threats: ThreatAnalysisRecord[];
  httpEvidences: HttpEvidence[];
  validatedFindings: ValidatedFinding[];
  pentestAssessments: PentestAssessmentRecord[];
  pentestFindings: PentestFinding[];
  pentestEvidences: PentestEvidenceRecord[];
  cachedVulns: VulnRecord[];
  watchlist: WatchlistItem[];
  auditLogs: AuditLogEntry[];
  onNavigate: (dest: FrontFaceDestination) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

const BANNER_TEXT = [
  "   ██████╗ ██████╗ ███╗   ██╗ ██████╗ ██╗   ██╗███████╗██████╗     ██╗  ██╗",
  "  ██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██║   ██║██╔════╝██╔══██╗    ██║  ██║",
  "  ██║     ██║   ██║██╔██╗ ██║██║   ██║██║   ██║█████╗  ██████╔╝    ███████║",
  "  ██║     ██║   ██║██║╚██╗██║██║   ██║██║   ██║██╔══╝  ██╔══██╗    ╚════██║",
  "  ╚██████╗╚██████╔╝██║ ╚████║╚██████╔╝╚██████╔╝███████╗██║  ██║         ██║",
  "   ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝         ╚═╝",
  "  CYBER CONQUER 4 — MOSTAFA CONTROL  |  JR7 TERMINAL  |  Safe Defensive Console",
].join("\n");

const COMMAND_LIST = [
  "help",
  "status",
  "tools",
  "explain",
  "ls",
  "labs",
  "adapters",
  "scope",
  "check",
  "nmap",
  "findings",
  "evidences",
  "vulns",
  "audit",
  "matrix",
  "open",
  "whoami",
  "date",
  "history",
  "banner",
  "clear",
];

const OPEN_ROUTES: Record<string, { label: string; dest: FrontFaceDestination }> = {
  front: { label: "الواجهة الرئيسية", dest: { type: "command_sub", sub: "core" } }, // overridden below
  home: { label: "الواجهة الرئيسية", dest: { type: "tab", tab: "command" } },
  control: { label: "MOSTAFA CONTROL", dest: { type: "tab", tab: "control" } },
  studio: { label: "استوديو الذكاء وتقارير Bug Bounty", dest: { type: "tab", tab: "studio" } },
  bootstrap: { label: "تهيئة Kali وScope & WAF", dest: { type: "tab", tab: "bootstrap" } },
  agents: { label: "الوكلاء الثلاثة وطرفية العمليات", dest: { type: "tab", tab: "ops_console" } },
  brakes: { label: "مكابح الاستقلالية وHAR", dest: { type: "tab", tab: "brakes" } },
  rag: { label: "قاعدة المعرفة وRAG", dest: { type: "tab", tab: "rag" } },
  containers: { label: "مركز الحاويات والأدوات", dest: { type: "tab", tab: "containers" } },
  core: { label: "النواة العصبية 3D", dest: { type: "command_sub", sub: "core" } },
  chat: { label: "المحادثة الحية", dest: { type: "command_sub", sub: "chat" } },
  council: { label: "مجلس الذكاء AI Council", dest: { type: "council" } },
  brains: { label: "مركز العقول وتعدد النماذج", dest: { type: "tab", tab: "brains" } },
  autonomous: { label: "المهمة التلقائية الموحدة (6 محركات)", dest: { type: "tab", tab: "autonomous" } },
  workflow: { label: "سير العمل الآمن", dest: { type: "command_sub", sub: "workflow" } },
  ops: { label: "التشغيل والصحة", dest: { type: "command_sub", sub: "ops" } },
  matrix: { label: "مصفوفة القدرات (143)", dest: { type: "command_sub", sub: "matrix" } },
  pentest: { label: "جناح Pentest المضبوط", dest: { type: "tab", tab: "pentest" } },
  metasploit: { label: "محوّل Metasploit السلبي", dest: { type: "pentest_adapter", adapterId: "metasploit" } },
  hydra: { label: "محوّل Hydra السلبي", dest: { type: "pentest_adapter", adapterId: "hydra" } },
  sqlmap: { label: "محوّل SQLmap السلبي", dest: { type: "pentest_adapter", adapterId: "sqlmap" } },
  ffuf: { label: "محوّل FFUF السلبي", dest: { type: "pentest_adapter", adapterId: "ffuf" } },
  nuclei: { label: "محوّل Nuclei السلبي", dest: { type: "pentest_adapter", adapterId: "nuclei" } },
  network: { label: "مختبر Nmap والنطاق YAML", dest: { type: "tab", tab: "network" } },
  nmap: { label: "مختبر Nmap والنطاق YAML", dest: { type: "tab", tab: "network" } },
  vulns: { label: "استخبارات الثغرات (Multi-Source)", dest: { type: "code_sub", sub: "vulns" } },
  validate: { label: "التحقق وكشف False Positive", dest: { type: "code_sub", sub: "validate" } },
  code: { label: "مراجعة الكود (13 لغة)", dest: { type: "code_sub", sub: "code" } },
  http: { label: "محلل HTTP والويب", dest: { type: "code_sub", sub: "http" } },
  threat: { label: "التهديدات وMITRE", dest: { type: "code_sub", sub: "threat" } },
  forensics: { label: "الجنائيات وSHA-256", dest: { type: "code_sub", sub: "forensics" } },
  reports: { label: "التقارير (14 قسماً AR/EN)", dest: { type: "knowledge_sub", sub: "reports" } },
  vault: { label: "الخزنة المشفّرة AES-GCM", dest: { type: "knowledge_sub", sub: "vault" } },
  kb: { label: "قاعدة المعرفة المحلية", dest: { type: "knowledge_sub", sub: "kb" } },
  audit: { label: "مركز التدقيق", dest: { type: "knowledge_sub", sub: "audit" } },
  local: { label: "الإعدادات المحلية وKali", dest: { type: "tab", tab: "local" } },
};

function makeLine(kind: TerminalLine["kind"], text: string): TerminalLine {
  return {
    id: `tl-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    kind,
    text,
  };
}

export function ConquerTerminalDrawer({
  open,
  onClose,
  emergencyStop,
  parsedScope,
  scopeYaml,
  assets,
  nmapHosts,
  codeReviews,
  threats,
  httpEvidences,
  validatedFindings,
  pentestAssessments,
  pentestFindings,
  pentestEvidences,
  cachedVulns,
  watchlist,
  auditLogs,
  onNavigate,
  onLogAudit,
}: ConquerTerminalDrawerProps) {
  const [expanded, setExpanded] = useState(false);
  const [input, setInput] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState(-1);
  const [lines, setLines] = useState<TerminalLine[]>([
    makeLine("banner", BANNER_TEXT),
    makeLine(
      "muted",
      "طرفية مختبر دفاعية آمنة (قراءة وفحص نطاق وتنقل فقط — بدون تنفيذ هجمات أو أوامر نظام خارجية). اكتب help لعرض الأوامر."
    ),
  ]);

  const inputRef = useRef<HTMLInputElement | null>(null);
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 60);
    }
  }, [open]);

  useEffect(() => {
    if (open) {
      endRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [lines, open]);

  const quickCommands = useMemo(
    () => [
      "status",
      "tools",
      "ls",
      "adapters",
      "nmap",
      "scope",
      "findings",
      "audit",
      "help",
    ],
    []
  );

  const pushLines = (...items: TerminalLine[]) => {
    setLines((prev) => [...prev, ...items].slice(-220));
  };

  const executeCommand = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;

    setHistory((prev) => [trimmed, ...prev.filter((h) => h !== trimmed)].slice(0, 50));
    setHistoryIdx(-1);
    pushLines(makeLine("cmd", `kali@conquer4:~$ ${trimmed}`));

    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const arg = parts.slice(1).join(" ").trim();

    // Block active offensive invocations politely and route to passive adapters
    if (
      cmd === "msfconsole" ||
      cmd === "msfvenom" ||
      (cmd === "sqlmap" && arg.length > 0) ||
      (cmd === "hydra" && arg.length > 0) ||
      (cmd === "ffuf" && arg.length > 0)
    ) {
      const targetTool =
        cmd === "msfconsole" || cmd === "msfvenom" ? "metasploit" : cmd;
      pushLines(
        makeLine(
          "warn",
          `[SAFETY GATE] تم إيقاف التشغيل النشط للأداة "${cmd}". هذه المنصة تفصل إدارة التقييم وتحليل التقارير عن التنفيذ النشط.`
        ),
        makeLine(
          "info",
          `استخدم الأمر: open ${targetTool} لاستيراد وتحليل تقرير مصرح به عبر المحوّل السلبي المستقل.`
        )
      );
      return;
    }

    switch (cmd) {
      case "clear":
      case "cls":
        setLines([makeLine("muted", "تم مسح شاشة الطرفية.")]);
        return;

      case "banner":
        pushLines(makeLine("banner", BANNER_TEXT));
        return;

      case "whoami":
        pushLines(
          makeLine(
            "ok",
            "kali@conquer4 (Owner: MOSTOFAJR7) | Role: Defensive Analyst | Mode: Fail-Closed Lab Console"
          )
        );
        return;

      case "date":
        pushLines(
          makeLine("info", new Date().toLocaleString("ar-EG") + " (" + new Date().toISOString() + ")")
        );
        return;

      case "history":
        if (history.length === 0) {
          pushLines(makeLine("muted", "لا توجد أوامر سابقة في السجل."));
          return;
        }
        pushLines(
          makeLine(
            "info",
            history
              .slice(0, 15)
              .map((h, i) => `  ${i + 1}. ${h}`)
              .join("\n")
          )
        );
        return;

      case "help":
        pushLines(
          makeLine(
            "info",
            [
              "الأوامر المتاحة (JR7 TERMINAL — Safe Defensive Console):",
              "  status              عرض ملخص حي لحالة المختبر وجميع العدادات",
              "  tools               عرض حالة سجل الأدوات والمحولات ومصدرها",
              "  explain <cmd/err>   شرح أمر أو مخرج أو خطأ عبر قاعدة المعرفة RAG",
              "  ls / labs           خريطة أقسام المختبر مع عدد العناصر في كل قسم",
              "  open <section>      الانتقال الفوري لأي قسم (control, rag, containers, metasploit, ...)",
              "  adapters            حالة المحولات الأربعة المستقلة (Metasploit / Hydra / SQLmap / FFUF)",
              "  scope               عرض سياسة النطاق YAML الحالية (allow / deny)",
              "  check <target>      فحص مستقل لهدف (IP/Domain) عبر Scope Gate وتوثيقه بالتدقيق",
              "  nmap                عرض مضيفات Nmap والمنافذ المستوردة",
              "  findings            عرض أحدث نتائج Pentest والنتائج المدققة",
              "  evidences           عرض الأدلة المجمّعة وبصمات SHA-256",
              "  vulns               عرض أبرز ثغرات CISA KEV وقائمة المراقبة",
              "  audit               آخر 10 أحداث من مركز التدقيق",
              "  matrix [keyword]    البحث في مصفوفة الـ 143 قدرة",
              "  whoami | date | history | banner | clear",
            ].join("\n")
          )
        );
        return;

      case "status": {
        const openPorts = nmapHosts.reduce((sum, h) => sum + h.ports.length, 0);
        const deniedCount = auditLogs.filter((l) => l.decision === "deny").length;
        const confirmedPt = pentestFindings.filter(
          (f) => f.validationStatus === "confirmed"
        ).length;
        pushLines(
          makeLine(
            emergencyStop ? "error" : "ok",
            [
              `Emergency Stop   : ${emergencyStop ? "ENGAGED (متوقف مؤقتاً)" : "CLEAR (نشط وآمن)"}`,
              `Capabilities     : ${MASTER_CAPABILITY_CATALOG_143.length} قدرة موثقة`,
              `Assets / Nmap    : ${assets.length} أصل · ${nmapHosts.length} مضيف · ${openPorts} منفذ`,
              `Pentest Suite    : ${pentestAssessments.length} تقييم · ${pentestFindings.length} نتيجة (${confirmedPt} مؤكد) · ${pentestEvidences.length} دليل SHA-256`,
              `Code / Threats   : ${codeReviews.length} مراجعة كود · ${threats.length} تحليل تهديد · ${httpEvidences.length} دليل HTTP`,
              `Vulns / Findings : ${cachedVulns.length} KEV · ${watchlist.length} مراقبة · ${validatedFindings.length} نتيجة مدققة`,
              `Audit Ledger     : ${auditLogs.length} سجل (${deniedCount} قرار حظر)`,
            ].join("\n")
          )
        );
        return;
      }

      case "ls":
      case "labs":
        pushLines(
          makeLine(
            "info",
            [
              "أقسام مختبر CYBER CONQUER 4 (اكتب open <name> للانتقال):",
              `  home / core       مركز القيادة والواجهة الرئيسية والنواة العصبية 3D`,
              `  autonomous        دورة العمل الأمنية التلقائية (6 محركات + Master Report)`,
              `  brains / council  مركز العقول (Multi-Model Gateway) ومجلس AI Council`,
              `  pentest           جناح اختبار الاختراق المضبوط (${pentestFindings.length} نتيجة)`,
              `    ├─ metasploit   محوّل Metasploit السلبي`,
              `    ├─ hydra        محوّل Hydra (حجب كلمات المرور تلقائياً)`,
              `    ├─ sqlmap       محوّل SQLmap (توثيق CWE-89)`,
              `    └─ ffuf         محوّل FFUF (اكتشاف المسارات الحساسة)`,
              `  network / nmap    مختبر Nmap وسياسة النطاق YAML (${nmapHosts.length} مضيف)`,
              `  vulns             استخبارات الثغرات CISA KEV (${cachedVulns.length})`,
              `  validate          التحقق وكشف False Positive (${validatedFindings.length})`,
              `  code              مراجعة الكود - 13 لغة (${codeReviews.length})`,
              `  http              محلل HTTP والويب (${httpEvidences.length})`,
              `  threat            تحليل التهديدات وMITRE (${threats.length})`,
              `  forensics         الجنائيات وسلسلة الحيازة SHA-256`,
              `  reports           بناء التقارير (14 قسماً AR/EN)`,
              `  vault             الخزنة المشفّرة AES-GCM`,
              `  kb                قاعدة المعرفة المحلية (MITRE/CWE/OWASP/NIST/CIS)`,
              `  audit             مركز التدقيق (${auditLogs.length} سجل)`,
              `  local             النموذج المحلي V4 Deep وتثبيت أداة ask على Kali`,
              `  matrix            مصفوفة القدرات الكاملة (143)`,
            ].join("\n")
          )
        );
        return;

      case "tools": {
        const adapterRows = PENTEST_ADAPTER_LIST.map((a) => {
          const count = pentestFindings.filter((f) => f.adapterId === a.id).length;
          return `  [ADAPTER] ${a.id.padEnd(11)} v${a.version.padEnd(5)} | passive_parser | ${count} findings`;
        });
        pushLines(
          makeLine(
            "ok",
            [
              "JR7 Tool Registry (Honest Preview Status):",
              "  [BUILTIN] scope-gate  v1.0  | fail_closed_yaml   | active",
              "  [BUILTIN] nmap-parser v1.2  | xml_txt_import     | active",
              "  [BUILTIN] rag-engine  v1.0  | local_bm25_json    | active",
              "  [BUILTIN] vuln-sync   v2.0  | kev_osv_ghsa_nvd   | active",
              "  [DOCKER ] live-cli    -     | requires Kali host | disconnected in preview",
              ...adapterRows,
            ].join("\n")
          )
        );
        return;
      }

      case "explain": {
        if (!arg) {
          pushLines(makeLine("warn", "الاستخدام: explain <command-or-error>  مثال: explain ARTEX أو explain Scope Checker"));
          return;
        }
        pushLines(makeLine("muted", `[JR7] جاري شرح "${arg}" بالاستناد إلى RAG المحلي...`));
        void (async () => {
          try {
            const kind = /error|fail|denied|exception/i.test(arg) ? "error" : "command";
            const res = await fetch("/api/conquer/terminal/explain", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ input: arg, kind }),
            });
            const data = (await res.json()) as {
              mode?: string;
              explanation?: string;
              sources?: string[];
              error?: string;
            };
            if (!res.ok) throw new Error(data.error ?? "تعذر الحصول على الشرح.");
            pushLines(
              makeLine("ok", `[${data.mode ?? "rag"}] ${data.explanation ?? "لا توجد نتيجة."}`),
              ...(data.sources && data.sources.length > 0
                ? [makeLine("muted", `المصادر: ${data.sources.join(" · ")}`)]
                : [])
            );
          } catch (err: unknown) {
            pushLines(
              makeLine(
                "error",
                err instanceof Error ? err.message : "فشل الاتصال بخدمة شرح الطرفية."
              )
            );
          }
        })();
        return;
      }

      case "adapters": {
        const rows = PENTEST_ADAPTER_LIST.map((a) => {
          const count = pentestFindings.filter((f) => f.adapterId === a.id).length;
          return `  [${a.id.padEnd(10)}] v${a.version.padEnd(5)} | ${a.acceptedFormats.padEnd(18)} | ${count} نتيجة | Passive Only`;
        });
        pushLines(
          makeLine(
            "ok",
            ["Independent Swappable Pentest Adapters (135–138):", ...rows].join("\n")
          )
        );
        return;
      }

      case "scope":
        pushLines(
          makeLine("info", "سياسة النطاق المستقلة (scope.yaml):"),
          makeLine("muted", scopeYaml.trim() || "لا توجد سياسة YAML محددة.")
        );
        return;

      case "check": {
        if (!arg) {
          pushLines(makeLine("warn", "الاستخدام: check <ip-or-domain>  مثال: check 192.168.10.10"));
          return;
        }
        const res = evaluateIndependentScope(arg, parsedScope);
        onLogAudit({
          actor: "scope_checker",
          action: "terminal_scope_check",
          decision: res.decision,
          target: arg,
          detail: res.reason,
          source: "ConquerTerminal",
        });
        pushLines(
          makeLine(
            res.allowed ? "ok" : "error",
            `[${res.allowed ? "ALLOW" : "DENY"}] ${arg} — ${res.reason}`
          )
        );
        return;
      }

      case "nmap": {
        if (nmapHosts.length === 0) {
          pushLines(makeLine("muted", "لا توجد مضيفات Nmap مستوردة حالياً. استخدم open network للاستيراد."));
          return;
        }
        const hostLines = nmapHosts.map((h) => {
          const ports = h.ports
            .map((p) => `${p.port}/${p.protocol}(${p.service})`)
            .join(", ");
          return `  ${h.ip.padEnd(15)} | ${(h.hostname || "-").padEnd(18)} | ${ports || "no open ports"}`;
        });
        pushLines(makeLine("info", [`Nmap Hosts (${nmapHosts.length}):`, ...hostLines].join("\n")));
        return;
      }

      case "findings": {
        if (pentestFindings.length === 0 && validatedFindings.length === 0) {
          pushLines(
            makeLine(
              "muted",
              "لا توجد نتائج مسجلة بعد. استخدم open pentest أو open validate لإضافة/استيراد نتائج."
            )
          );
          return;
        }
        const linesOut: string[] = [];
        if (pentestFindings.length > 0) {
          linesOut.push(`Pentest Findings (${pentestFindings.length}):`);
          pentestFindings.slice(0, 8).forEach((f) => {
            linesOut.push(
              `  [${f.severity.toUpperCase().padEnd(8)}] [${f.adapterId}] ${f.title} (${f.validationStatus})`
            );
          });
        }
        if (validatedFindings.length > 0) {
          linesOut.push(`Validated Findings (${validatedFindings.length}):`);
          validatedFindings.slice(0, 6).forEach((f) => {
            linesOut.push(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.title} (${f.status})`);
          });
        }
        pushLines(makeLine("info", linesOut.join("\n")));
        return;
      }

      case "evidences": {
        if (pentestEvidences.length === 0 && httpEvidences.length === 0) {
          pushLines(makeLine("muted", "لا توجد أدلة محفوظة حالياً."));
          return;
        }
        const evLines: string[] = [];
        pentestEvidences.slice(0, 8).forEach((ev) => {
          evLines.push(
            `  [PT/${ev.adapterId}] ${ev.sourceName} | ${ev.findingsCount} findings | redacted:${ev.redactedSecretsCount} | sha256:${ev.sha256.slice(0, 12)}...`
          );
        });
        httpEvidences.slice(0, 5).forEach((ev) => {
          evLines.push(`  [HTTP] ${ev.title} | ${ev.severity}`);
        });
        pushLines(makeLine("ok", [`Collected Evidence (${pentestEvidences.length + httpEvidences.length}):`, ...evLines].join("\n")));
        return;
      }

      case "vulns": {
        if (cachedVulns.length === 0 && watchlist.length === 0) {
          pushLines(
            makeLine(
              "muted",
              "لم تتم مزامنة ثغرات CISA KEV بعد. استخدم open vulns لبدء المزامنة."
            )
          );
          return;
        }
        const vLines = cachedVulns
          .slice(0, 8)
          .map((v) => `  ${v.cveId.padEnd(16)} | ${v.vendor} ${v.product} | ${v.title}`);
        pushLines(
          makeLine(
            "info",
            [
              `CISA KEV (${cachedVulns.length}) · Watchlist (${watchlist.length}):`,
              ...vLines,
            ].join("\n")
          )
        );
        return;
      }

      case "audit": {
        const recent = auditLogs.slice(0, 10);
        if (recent.length === 0) {
          pushLines(makeLine("muted", "سجل التدقيق فارغ."));
          return;
        }
        const rows = recent.map(
          (l) =>
            `  ${l.timestamp.slice(11, 19)} [${l.decision.toUpperCase().padEnd(5)}] ${l.action} -> ${l.target}`
        );
        pushLines(makeLine("info", [`Latest Audit Entries (${recent.length}):`, ...rows].join("\n")));
        return;
      }

      case "matrix": {
        const q = arg.toLowerCase();
        const matches = q
          ? MASTER_CAPABILITY_CATALOG_143.filter(
              (c) =>
                c.name.toLowerCase().includes(q) ||
                c.layer.toLowerCase().includes(q) ||
                c.location.toLowerCase().includes(q) ||
                c.note.toLowerCase().includes(q)
            )
          : MASTER_CAPABILITY_CATALOG_143.slice(0, 12);
        if (matches.length === 0) {
          pushLines(makeLine("warn", `لم يُعثر على قدرات مطابقة لـ "${arg}".`));
          return;
        }
        pushLines(
          makeLine(
            "info",
            [
              `نتائج مصفوفة القدرات (${matches.length} من ${MASTER_CAPABILITY_CATALOG_143.length}):`,
              ...matches
                .slice(0, 14)
                .map((m) => `  #${String(m.num).padStart(3, "0")} [${m.status}] ${m.name} — ${m.location} (${m.layer})`),
            ].join("\n")
          )
        );
        return;
      }

      case "open": {
        const key = arg.toLowerCase();
        const route = OPEN_ROUTES[key];
        if (!route) {
          pushLines(
            makeLine(
              "warn",
              `القسم "${arg}" غير معروف. الأقسام المتاحة: ${Object.keys(OPEN_ROUTES).join(", ")}`
            )
          );
          return;
        }
        if (key === "front") {
          onNavigate({ type: "tab", tab: "command" });
        } else {
          onNavigate(route.dest);
        }
        pushLines(makeLine("ok", `تم الانتقال إلى: ${route.label}`));
        return;
      }

      default:
        pushLines(
          makeLine(
            "error",
            `الأمر "${cmd}" غير معروف في طرفية المختبر الآمنة. اكتب help لعرض الأوامر المتاحة.`
          )
        );
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      executeCommand(input);
      setInput("");
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (history.length === 0) return;
      const nextIdx = Math.min(historyIdx + 1, history.length - 1);
      setHistoryIdx(nextIdx);
      setInput(history[nextIdx]);
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setInput("");
        return;
      }
      const nextIdx = historyIdx - 1;
      setHistoryIdx(nextIdx);
      setInput(history[nextIdx]);
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      const parts = input.split(/\s+/);
      if (parts.length === 1) {
        const prefix = parts[0].toLowerCase();
        const match = COMMAND_LIST.find((c) => c.startsWith(prefix));
        if (match) setInput(match + " ");
      } else if (parts[0].toLowerCase() === "open" && parts.length === 2) {
        const prefix = parts[1].toLowerCase();
        const match = Object.keys(OPEN_ROUTES).find((k) => k.startsWith(prefix));
        if (match) setInput(`open ${match}`);
      }
      return;
    }
    if (e.key === "Escape") {
      onClose();
    }
  };

  if (!open) return null;

  return (
    <div
      className={`fixed inset-x-0 bottom-0 z-50 border-t border-cyan-500/50 bg-[#05080f]/98 backdrop-blur-md shadow-[0_-12px_40px_rgba(0,0,0,0.75)] flex flex-col transition-all ${
        expanded ? "h-[68vh]" : "h-[310px]"
      }`}
      dir="ltr"
    >
      {/* Terminal Window Bar */}
      <div className="h-10 px-3 sm:px-4 border-b border-[#1f2b3c] bg-[#0a0f18] flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <div className="flex items-center gap-1.5 mr-1">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500/90" />
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400/90" />
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400/90" />
          </div>
          <TerminalIcon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="font-mono text-xs font-semibold text-white truncate">
            JR7 TERMINAL — kali@conquer4: ~
          </span>
        </div>

        <div className="hidden md:flex items-center gap-1 overflow-x-auto">
          {quickCommands.map((qc) => (
            <button
              key={qc}
              type="button"
              onClick={() => executeCommand(qc)}
              className="px-2 py-0.5 rounded border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-[10px] font-mono text-slate-300 hover:text-cyan-200 cursor-pointer whitespace-nowrap"
            >
              {qc}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={() => setLines([makeLine("muted", "تم مسح شاشة الطرفية.")])}
            className="p-1.5 rounded hover:bg-white/5 text-slate-400 hover:text-white cursor-pointer"
            title="Clear"
            aria-label="Clear terminal"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="p-1.5 rounded hover:bg-white/5 text-slate-400 hover:text-cyan-300 cursor-pointer"
            title={expanded ? "Compact" : "Expand"}
            aria-label="Toggle terminal height"
          >
            {expanded ? (
              <Minimize2 className="w-3.5 h-3.5" />
            ) : (
              <Maximize2 className="w-3.5 h-3.5" />
            )}
          </button>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded hover:bg-red-500/20 text-slate-400 hover:text-red-300 cursor-pointer"
            title="Close (Esc)"
            aria-label="Close terminal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Output */}
      <div
        className="flex-1 overflow-y-auto px-4 py-3 font-mono text-[12px] leading-relaxed space-y-1.5 select-text"
        onClick={() => inputRef.current?.focus()}
      >
        {lines.map((line) => {
          const colorCls =
            line.kind === "banner"
              ? "text-cyan-400 text-[10px] leading-tight overflow-x-auto"
              : line.kind === "cmd"
              ? "text-white font-semibold pt-1"
              : line.kind === "ok"
              ? "text-emerald-300"
              : line.kind === "warn"
              ? "text-amber-300"
              : line.kind === "error"
              ? "text-red-400"
              : line.kind === "muted"
              ? "text-slate-400"
              : "text-slate-200";
          return (
            <pre
              key={line.id}
              className={`whitespace-pre-wrap break-words font-mono m-0 ${colorCls}`}
              dir={/[\u0600-\u06FF]/.test(line.text) && line.kind !== "cmd" ? "rtl" : "ltr"}
            >
              {line.text}
            </pre>
          );
        })}
        <div ref={endRef} />
      </div>

      {/* Input Prompt */}
      <div className="h-11 px-4 border-t border-[#1f2b3c] bg-[#070b11] flex items-center gap-2 shrink-0">
        <span className="font-mono text-xs font-bold shrink-0">
          <span className="text-red-500">┌──(</span>
          <span className="text-cyan-400">kali㉿conquer4</span>
          <span className="text-red-500">)-[</span>
          <span className="text-slate-100">~</span>
          <span className="text-red-500">]$</span>
        </span>
        <input
          ref={inputRef}
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="اكتب أمراً مثل: status · ls · check 192.168.10.10 · open metasploit · help"
          spellCheck={false}
          autoComplete="off"
          className="flex-1 bg-transparent text-xs font-mono text-white placeholder:text-slate-500 focus:outline-none"
        />
      </div>
    </div>
  );
}
