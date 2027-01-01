import { ArrowLeft, BrainCircuit, Database, Network, Target, Terminal, Workflow } from "lucide-react";
import type { PentestAdapterId } from "../types/pentest";
import { ToolIcon, type ToolIconId } from "./ToolIcons";

export type FrontFaceDestination =
  | { type: "tab"; tab: "command" | "control" | "studio" | "ops_console" | "brakes" | "bootstrap" | "rag" | "containers" | "autonomous" | "brains" | "pentest" | "network" | "code" | "knowledge" | "local" }
  | { type: "command_sub"; sub: "core" | "chat" | "ops" | "workflow" | "orchestrator" | "matrix" }
  | { type: "council" }
  | { type: "pentest_adapter"; adapterId: PentestAdapterId }
  | { type: "code_sub"; sub: "vulns" | "validate" | "code" | "http" | "threat" | "forensics" }
  | { type: "knowledge_sub"; sub: "reports" | "vault" | "kb" | "audit" };

export interface FrontFaceStats {
  assets: number;
  nmapHosts?: number;
  codeReviews?: number;
  httpEvidences?: number;
  threats?: number;
  custodyItems?: number;
  auditLogs?: number;
  kevCount?: number;
  reportsCount?: number;
  findings: number;
  pentestFindings: number;
  capabilities: number;
}

interface ConquerFrontFaceProps {
  onNavigate: (dest: FrontFaceDestination) => void;
  onOpenTerminal?: () => void;
  stats: FrontFaceStats;
}

const EMBLEM_URL =
  "/assets/aistudio/_________________4_____________1__4e4d8225.png";

export function ConquerFrontFace({
  onNavigate,
  onOpenTerminal,
  stats,
}: ConquerFrontFaceProps) {
  const aiBrainItems: Array<{
    title: string;
    sub: string;
    iconId: ToolIconId;
    dest: FrontFaceDestination;
  }> = [
    {
      title: "CONQUER AI",
      sub: "Local Intelligence · V4",
      iconId: "conquer_ai",
      dest: { type: "tab", tab: "local" },
    },
    {
      title: "Multi-Model Gateway",
      sub: "Claude · Gemini · OpenAI",
      iconId: "gateway",
      dest: { type: "tab", tab: "brains" },
    },
    {
      title: "Live Chat & AI Council",
      sub: "Ask · Compare · Verify",
      iconId: "council",
      dest: { type: "council" },
    },
    {
      title: "3D Neural Core",
      sub: "Interactive Architecture",
      iconId: "core",
      dest: { type: "command_sub", sub: "core" },
    },
  ];

  const securityEngineItems: Array<{
    title: string;
    sub: string;
    iconId: ToolIconId;
    dest: FrontFaceDestination;
  }> = [
    {
      title: "Nmap",
      sub: "Network & Ports",
      iconId: "nmap",
      dest: { type: "tab", tab: "network" },
    },
    {
      title: "Metasploit",
      sub: "Passive Intel Adapter",
      iconId: "metasploit",
      dest: { type: "pentest_adapter", adapterId: "metasploit" },
    },
    {
      title: "SQLmap",
      sub: "SQLi Report Adapter",
      iconId: "sqlmap",
      dest: { type: "pentest_adapter", adapterId: "sqlmap" },
    },
    {
      title: "Hydra",
      sub: "Auth Policy Adapter",
      iconId: "hydra",
      dest: { type: "pentest_adapter", adapterId: "hydra" },
    },
    {
      title: "FFUF",
      sub: "Web Path Adapter",
      iconId: "ffuf",
      dest: { type: "pentest_adapter", adapterId: "ffuf" },
    },
  ];

  const pentestSuiteItems: Array<{
    title: string;
    sub: string;
    iconId: ToolIconId;
    dest: FrontFaceDestination;
  }> = [
    {
      title: "Assessment Orchestrator",
      sub: "Plan · Gate · Collect",
      iconId: "orchestrator",
      dest: { type: "tab", tab: "pentest" },
    },
    {
      title: "OWASP / HTTP Analyzer",
      sub: "Web Evidence Review",
      iconId: "zap",
      dest: { type: "code_sub", sub: "http" },
    },
    {
      title: "Semgrep / Code Intel",
      sub: "13 Languages Audit",
      iconId: "semgrep",
      dest: { type: "code_sub", sub: "code" },
    },
    {
      title: "YAML Scope Gate",
      sub: "Independent Authorization",
      iconId: "scope",
      dest: { type: "tab", tab: "network" },
    },
  ];

  const knowledgeItems: Array<{
    title: string;
    sub: string;
    iconId: ToolIconId;
    dest: FrontFaceDestination;
  }> = [
    {
      title: "MITRE ATT&CK · CVE",
      sub: "Local Knowledge Base",
      iconId: "mitre",
      dest: { type: "knowledge_sub", sub: "kb" },
    },
    {
      title: "Report Builder",
      sub: "14-Section AR / EN",
      iconId: "report",
      dest: { type: "knowledge_sub", sub: "reports" },
    },
    {
      title: "Risk Prioritization",
      sub: "Validation & Triage",
      iconId: "validate",
      dest: { type: "code_sub", sub: "validate" },
    },
    {
      title: "Evidence Vault",
      sub: "AES-GCM Encrypted",
      iconId: "vault",
      dest: { type: "knowledge_sub", sub: "vault" },
    },
  ];

  const labZones: Array<{
    code: string;
    title: string;
    subtitle: string;
    rooms: Array<{
      iconId: ToolIconId;
      title: string;
      en: string;
      desc: string;
      metric: string;
      dest: FrontFaceDestination | "terminal";
    }>;
  }> = [
    {
      code: "ZONE 01",
      title: "القيادة والذكاء الاصطناعي",
      subtitle: "التنسيق المركزي، المحادثة، وتوجيه نماذج الذكاء المتعددة.",
      rooms: [
        {
          iconId: "core",
          title: "النواة العصبية 3D",
          en: "Neural Core",
          desc: "خريطة تفاعلية ثلاثية الأبعاد تربط جميع المحركات والأصول.",
          metric: `${stats.assets} أصل`,
          dest: { type: "command_sub", sub: "core" },
        },
        {
          iconId: "chat",
          title: "المحادثة الحية",
          en: "CONQUER Live Chat",
          desc: "مساعد تحليلي مباشر يقرأ سياق المختبر والتقارير المرفقة.",
          metric: "جلسات محفوظة",
          dest: { type: "command_sub", sub: "chat" },
        },
        {
          iconId: "council",
          title: "مجلس الذكاء",
          en: "AI Council",
          desc: "مقارنة مخرجات النماذج وإظهار نقاط الاتفاق والاختلاف.",
          metric: "Multi-Model",
          dest: { type: "council" },
        },
        {
          iconId: "gateway",
          title: "مركز العقول",
          en: "Model Router",
          desc: "إدارة Claude وGemini وOpenAI والمحلي وسياسات التحويل الاحتياطي.",
          metric: "بوابة موحدة",
          dest: { type: "tab", tab: "brains" },
        },
        {
          iconId: "workflow",
          title: "المهمة التلقائية الموحدة",
          en: "Autonomous Workflow",
          desc: "أدخل رابط/دومين/IP لتشغيل 6 محركات بالتوازي وإصدار Master Report.",
          metric: "6 محركات",
          dest: { type: "tab", tab: "autonomous" },
        },
        {
          iconId: "ops",
          title: "التشغيل والصحة",
          en: "Ops & Health",
          desc: "إدارة المهام والارتباطات وحالة المحركات والموارد.",
          metric: "مراقبة حية",
          dest: { type: "command_sub", sub: "ops" },
        },
      ],
    },
    {
      code: "ZONE 02",
      title: "الاستطلاع والشبكة وجناح Pentest المضبوط",
      subtitle: "تحليل مخرجات الأدوات المصرح بها فقط عبر محولات سلبية مستقلة وبوابة نطاق.",
      rooms: [
        {
          iconId: "nmap",
          title: "مختبر Nmap والنطاق",
          en: "Network & YAML Scope",
          desc: "استيراد وتحليل فحوصات الشبكة وكشف الانحراف وفحص النطاق YAML.",
          metric: `${stats.nmapHosts ?? 0} مضيف`,
          dest: { type: "tab", tab: "network" },
        },
        {
          iconId: "metasploit",
          title: "محوّل Metasploit",
          en: "Passive Adapter",
          desc: "استيراد تقارير نتائج التقييم وتجريد أي حمولات أو أسرار تلقائياً.",
          metric: "مستقل v1",
          dest: { type: "pentest_adapter", adapterId: "metasploit" },
        },
        {
          iconId: "hydra",
          title: "محوّل Hydra",
          en: "Auth Policy Adapter",
          desc: "تقييم سياسات المصادقة مع إخفاء كلمات المرور فورياً.",
          metric: "حجب تلقائي",
          dest: { type: "pentest_adapter", adapterId: "hydra" },
        },
        {
          iconId: "sqlmap",
          title: "محوّل SQLmap",
          en: "CWE-89 Adapter",
          desc: "توثيق تقارير SQL Injection وربط توصيات الاستعلامات المعلّمة.",
          metric: "دفاعي فقط",
          dest: { type: "pentest_adapter", adapterId: "sqlmap" },
        },
        {
          iconId: "ffuf",
          title: "محوّل FFUF",
          en: "Web Discovery Adapter",
          desc: "تحليل المسارات المكتشفة وإبراز الملفات الحساسة مثل .env و.git.",
          metric: "JSON / TXT",
          dest: { type: "pentest_adapter", adapterId: "ffuf" },
        },
        {
          iconId: "terminal",
          title: "طرفية المختبر",
          en: "Kali Safe Terminal",
          desc: "وحدة تحكم سريعة لفحص النطاق وعرض العدادات والتنقل السريع بالأوامر.",
          metric: "Ctrl + `",
          dest: "terminal",
        },
      ],
    },
    {
      code: "ZONE 03",
      title: "مختبر الكود والثغرات والتهديدات والجنائيات",
      subtitle: "تحقق عميق من الأدلة والملفات ومؤشرات الاختراق وسلامة الحيازة.",
      rooms: [
        {
          iconId: "kev",
          title: "استخبارات الثغرات",
          en: "CISA KEV & Watchlist",
          desc: "مزامنة الثغرات المستغلة فعلياً ومطابقتها مع أصول المختبر.",
          metric: `${stats.kevCount ?? 0} KEV`,
          dest: { type: "code_sub", sub: "vulns" },
        },
        {
          iconId: "validate",
          title: "التحقق وإعادة الاختبار",
          en: "False Positive Triage",
          desc: "تمييز النتائج المؤكدة من المحتملة والإيجابيات الكاذبة وخطط المعالجة.",
          metric: `${stats.findings} نتيجة`,
          dest: { type: "code_sub", sub: "validate" },
        },
        {
          iconId: "semgrep",
          title: "مراجعة الكود (13 لغة)",
          en: "Static Code Intel",
          desc: "فحص الأنماط الأمنية والأسرار المكشوفة في الشيفرة المصدرية.",
          metric: `${stats.codeReviews ?? 0} مراجعة`,
          dest: { type: "code_sub", sub: "code" },
        },
        {
          iconId: "zap",
          title: "محلل HTTP والويب",
          en: "Web Evidence Analyzer",
          desc: "تحليل طلبات واستجابات HTTP وترويسات الحماية وOWASP.",
          metric: `${stats.httpEvidences ?? 0} دليل`,
          dest: { type: "code_sub", sub: "http" },
        },
        {
          iconId: "mitre",
          title: "مختبر التهديدات",
          en: "IOC & MITRE Mapping",
          desc: "تصنيف مؤشرات الاختراق وربطها بتكتيكات وتقنيات MITRE ATT&CK.",
          metric: `${stats.threats ?? 0} تحليل`,
          dest: { type: "code_sub", sub: "threat" },
        },
        {
          iconId: "forensics",
          title: "السجلات والجنائيات",
          en: "SHA-256 Chain of Custody",
          desc: "توثيق سلسلة الحيازة والتحقق من بصمات الملفات والأدلة.",
          metric: `${stats.custodyItems ?? 0} عنصر`,
          dest: { type: "code_sub", sub: "forensics" },
        },
      ],
    },
    {
      code: "ZONE 04",
      title: "المعرفة والتقارير والحوكمة والبيئة المحلية",
      subtitle: "حفظ الأدلة مشفراً، إصدار التقارير النهائية، وتشغيل الحزمة المحلية على Kali.",
      rooms: [
        {
          iconId: "report",
          title: "منشئ التقارير",
          en: "14-Section AR / EN",
          desc: "توليد تقارير تنفيذية وفنية كاملة مع إمكانية إرسالها للمحادثة.",
          metric: `${stats.reportsCount ?? 0} تقرير`,
          dest: { type: "knowledge_sub", sub: "reports" },
        },
        {
          iconId: "vault",
          title: "خزنة الأدلة المشفّرة",
          en: "AES-256-GCM Vault",
          desc: "حفظ واستعادة مساحة العمل والأدلة بتشفير محلي كامل داخل المتصفح.",
          metric: "تشفير محلي",
          dest: { type: "knowledge_sub", sub: "vault" },
        },
        {
          iconId: "checkov",
          title: "قاعدة المعرفة المحلية",
          en: "MITRE · OWASP · CIS",
          desc: "مرجع سريع للمعايير الأمنية وربط NIST وCIS والضوابط الدفاعية.",
          metric: "مرجع مدمج",
          dest: { type: "knowledge_sub", sub: "kb" },
        },
        {
          iconId: "audit",
          title: "مركز التدقيق والحوكمة",
          en: "Audit Ledger",
          desc: "سجل زمني موثق لجميع قرارات السماح والحظر والإيقاف الطارئ.",
          metric: `${stats.auditLogs ?? 0} حدث`,
          dest: { type: "knowledge_sub", sub: "audit" },
        },
        {
          iconId: "kali",
          title: "البيئة المحلية وKali",
          en: "V4 Deep · ask CLI",
          desc: "حزمة التشغيل المحلية على Ollama وإضافات النظام وأداة ask على Kali.",
          metric: "Ollama V4",
          dest: { type: "tab", tab: "local" },
        },
        {
          iconId: "matrix",
          title: "مصفوفة القدرات الكاملة",
          en: "Status Matrix",
          desc: "فهرس موحد يوثق حالة كل قدرة من الـ 143 قدرة في المنصة.",
          metric: `${stats.capabilities} قدرة`,
          dest: { type: "command_sub", sub: "matrix" },
        },
      ],
    },
  ];

  return (
    <div className="space-y-5">
      {/* Main Emblem Face Framed with Real Interactive Quadrant Launchers */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left Flank: AI Brain Center + Security Engines */}
        <div className="xl:col-span-3 flex flex-col gap-4 justify-between">
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2">
              <span className="font-cyber text-[11px] font-bold tracking-wider text-red-400" dir="ltr">
                AI BRAIN CENTER
              </span>
              <BrainCircuit className="w-4 h-4 text-red-500" />
            </div>
            <div className="space-y-1.5">
              {aiBrainItems.map((item) => (
                <button
                  key={item.title}
                  type="button"
                  onClick={() => onNavigate(item.dest)}
                  className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg border border-transparent hover:border-cyan-500/40 bg-[#070b11] hover:bg-cyan-500/10 text-left transition-colors cursor-pointer"
                  dir="ltr"
                >
                  <ToolIcon id={item.iconId} size="sm" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-white truncate">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {item.sub}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2">
              <span className="font-cyber text-[11px] font-bold tracking-wider text-cyan-400" dir="ltr">
                SECURITY ENGINES
              </span>
              <Network className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="space-y-1.5">
              {securityEngineItems.map((item) => (
                <button
                  key={item.title}
                  type="button"
                  onClick={() => onNavigate(item.dest)}
                  className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg bg-[#070b11] border border-transparent hover:border-cyan-500/40 hover:bg-cyan-500/10 text-left transition-colors cursor-pointer"
                  dir="ltr"
                >
                  <ToolIcon id={item.iconId} size="sm" />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-white truncate">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {item.sub}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </section>
        </div>

        {/* Center Hero Face: User's Attached CYBER CONQUER 4 Artwork */}
        <section className="xl:col-span-6 relative rounded-2xl border border-[#1f2b3c] bg-[#070b11] overflow-hidden min-h-[380px] flex flex-col justify-end">
          <img
            src={EMBLEM_URL}
            alt="CYBER CONQUER 4 — Local Cyber Intelligence Platform"
            referrerPolicy="no-referrer"
            className="absolute inset-0 w-full h-full object-cover object-center"
          />
          <div
            className="absolute inset-0 bg-gradient-to-t from-[#070b11] via-[#070b11]/40 to-transparent"
            aria-hidden="true"
          />
          <div className="relative z-10 p-5 space-y-3 text-center">
            <div className="font-cyber text-xs tracking-[0.22em] text-cyan-300" dir="ltr">
              LOCAL · POWERFUL · SECURE
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate({ type: "tab", tab: "autonomous" })}
                className="px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-bold cursor-pointer transition-colors whitespace-nowrap"
              >
                المهمة التلقائية (6 محركات)
              </button>
              <button
                type="button"
                onClick={() => onNavigate({ type: "tab", tab: "pentest" })}
                className="px-3.5 py-2 rounded-lg border border-cyan-500/60 bg-[#070b11]/85 hover:bg-cyan-500/20 text-cyan-200 text-xs font-bold cursor-pointer transition-colors whitespace-nowrap"
              >
                جناح Pentest
              </button>
              <button
                type="button"
                onClick={() => onNavigate({ type: "council" })}
                className="px-3.5 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11]/85 hover:border-red-500/60 text-slate-100 text-xs font-semibold cursor-pointer transition-colors whitespace-nowrap"
              >
                AI Council
              </button>
              {onOpenTerminal && (
                <button
                  type="button"
                  onClick={onOpenTerminal}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-emerald-500/50 bg-[#070b11]/90 hover:bg-emerald-500/15 text-emerald-200 text-xs font-mono font-bold cursor-pointer transition-colors whitespace-nowrap"
                  dir="ltr"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Terminal &gt;_</span>
                </button>
              )}
            </div>
          </div>
        </section>

        {/* Right Flank: Pentest Suite + Knowledge & Reports */}
        <div className="xl:col-span-3 flex flex-col gap-4 justify-between">
          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2">
              <span className="font-cyber text-[11px] font-bold tracking-wider text-red-400" dir="ltr">
                PENTEST SUITE
              </span>
              <Target className="w-4 h-4 text-red-500" />
            </div>
            <div className="space-y-1.5">
              {pentestSuiteItems.map((item) => (
                <button
                  key={item.title}
                  type="button"
                  onClick={() => onNavigate(item.dest)}
                  className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg border border-transparent hover:border-red-500/40 bg-[#070b11] hover:bg-red-500/10 text-left transition-colors cursor-pointer"
                  dir="ltr"
                >
                  <ToolIcon id={item.iconId} size="sm" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-white truncate">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {item.sub}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2.5">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2">
              <span className="font-cyber text-[11px] font-bold tracking-wider text-cyan-400" dir="ltr">
                KNOWLEDGE & REPORTS
              </span>
              <Database className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="space-y-1.5">
              {knowledgeItems.map((item) => (
                <button
                  key={item.title}
                  type="button"
                  onClick={() => onNavigate(item.dest)}
                  className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg border border-transparent hover:border-cyan-500/40 bg-[#070b11] hover:bg-cyan-500/10 text-left transition-colors cursor-pointer"
                  dir="ltr"
                >
                  <ToolIcon id={item.iconId} size="sm" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-white truncate">
                      {item.title}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate">
                      {item.sub}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </section>
        </div>
      </div>

      {/* Bottom Quick Ribbon */}
      <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] px-4 py-3 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 items-center text-center">
        <button
          type="button"
          onClick={() => onNavigate({ type: "command_sub", sub: "workflow" })}
          className="text-xs text-slate-300 hover:text-cyan-300 cursor-pointer flex items-center justify-center gap-1.5"
        >
          <Workflow className="w-3.5 h-3.5 text-cyan-400" />
          <span>سير العمل</span>
        </button>
        <button
          type="button"
          onClick={() => onNavigate({ type: "command_sub", sub: "ops" })}
          className="text-xs text-slate-300 hover:text-cyan-300 cursor-pointer"
        >
          الصحة والتشغيل
        </button>
        <button
          type="button"
          onClick={() => onNavigate({ type: "knowledge_sub", sub: "audit" })}
          className="text-xs text-slate-300 hover:text-cyan-300 cursor-pointer"
        >
          الحوكمة والتدقيق
        </button>
        <div className="hidden lg:block font-cyber text-xs text-red-400 tracking-wider" dir="ltr">
          Conquer More...
        </div>
        <div className="text-[11px] font-mono text-slate-400 tabular-nums">
          {stats.assets} أصل · {stats.pentestFindings} Pentest
        </div>
        <button
          type="button"
          onClick={() => onNavigate({ type: "code_sub", sub: "vulns" })}
          className="text-xs text-slate-300 hover:text-cyan-300 cursor-pointer"
        >
          CISA KEV
        </button>
        <button
          type="button"
          onClick={() => onNavigate({ type: "command_sub", sub: "matrix" })}
          className="text-xs font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer tabular-nums"
        >
          {stats.capabilities} قدرة
        </button>
      </section>

      {/* Clear Structured Lab Directory — Every Room & Tool Location Made Explicit */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0a0f18] p-5 sm:p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 border-b border-[#1f2b3c] pb-4">
          <div>
            <div className="font-cyber text-[10px] tracking-[0.22em] text-cyan-400" dir="ltr">
              LAB ARCHITECTURE & ROOM DIRECTORY
            </div>
            <h2 className="text-lg font-bold text-white mt-1">
              خريطة أقسام المختبر الكاملة — أماكن الأدوات والغرف
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              دليل بصري واضح لجميع غرف مختبر CYBER CONQUER 4 موزعة حسب مرحلة العمل، مع أيقونة مخصصة لكل أداة وعداد حي لمحتوى كل قسم.
            </p>
          </div>
          {onOpenTerminal && (
            <button
              type="button"
              onClick={onOpenTerminal}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 hover:bg-cyan-950/60 text-cyan-200 text-xs font-semibold cursor-pointer self-start sm:self-auto"
            >
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              <span>افتح الطرفية (ls / open)</span>
            </button>
          )}
        </div>

        <div className="space-y-6">
          {labZones.map((zone) => (
            <div key={zone.code} className="space-y-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#1f2b3c]/70 pb-2">
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-[10px] font-bold text-red-400 tracking-wider" dir="ltr">
                    {zone.code}
                  </span>
                  <h3 className="text-sm font-bold text-white">{zone.title}</h3>
                </div>
                <span className="text-[11px] text-slate-400">{zone.subtitle}</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                {zone.rooms.map((room) => (
                  <button
                    key={room.title}
                    type="button"
                    onClick={() => {
                      if (room.dest === "terminal") {
                        onOpenTerminal?.();
                      } else {
                        onNavigate(room.dest);
                      }
                    }}
                    className="group text-right rounded-xl border border-[#1f2b3c] bg-[#0d131d] hover:border-cyan-500/50 hover:bg-[#111926] p-3.5 transition-colors cursor-pointer flex items-start gap-3"
                  >
                    <ToolIcon id={room.iconId} size="lg" />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-bold text-white truncate">
                          {room.title}
                        </span>
                        <span className="font-mono text-[10px] text-cyan-400 tabular-nums shrink-0" dir="ltr">
                          {room.metric}
                        </span>
                      </div>
                      <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                        {room.en}
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed line-clamp-2">
                        {room.desc}
                      </p>
                      <div className="pt-0.5 flex items-center gap-1 text-[10px] font-semibold text-cyan-400/90 group-hover:text-cyan-300">
                        <span>فتح القسم</span>
                        <ArrowLeft className="w-3 h-3" />
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
