import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  Workflow,
} from "lucide-react";
import type { AuditLogEntry } from "../types/conquer";
import type { PentestAdapterId, ScopeWafProfile } from "../types/pentest";
import type { FrontFaceDestination } from "./ConquerFrontFace";

interface LocalToolStatus {
  id: string;
  name: string;
  binary: string;
  roleAr: string;
  installed: boolean;
  path: string | null;
  adapterAvailable: boolean;
  mode: "local_cli_detected" | "passive_adapter_only";
}

interface BootstrapSnapshot {
  checkedAt: string;
  environment: "kali_or_linux_local" | "cloud_preview_sandbox";
  nodeVersion: string;
  platform: string;
  tools: LocalToolStatus[];
  artex: {
    connected: boolean;
    endpoint: string;
    httpStatus: number | null;
    mode: "artex_connected" | "local_fallback";
    checkedAt: string;
    detail: string;
  };
  ollama: {
    connected: boolean;
    endpoint: string;
    detail: string;
  };
  honestyNote: string;
}

interface BootstrapAndScopeViewProps {
  profiles: ScopeWafProfile[];
  onSaveProfile: (profile: ScopeWafProfile) => void;
  onDeleteProfile: (id: string) => void;
  onApplyProfileToScopeYaml: (yaml: string, profileName: string) => void;
  onNavigate: (dest: FrontFaceDestination) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

export function buildYamlFromProfile(p: ScopeWafProfile): string {
  const allowLines = p.allowedTargets.map((t) => `  - ${t}`).join("\n");
  const denyLines = p.outOfScope.map((t) => `  - ${t}`).join("\n");
  return `engagement: "${p.name}"
authorized_by: "${p.programRef || "Authorized Program"}"
valid_from: "${p.updatedAt.slice(0, 10)}"
valid_until: "2027-12-31"
working_hours: "00:00-23:59"
block_shell_chaining: true
allowed_targets:
${allowLines || "  - 192.168.10.0/24"}
denied_targets:
${denyLines || "  - 127.0.0.1"}
`;
}

export function BootstrapAndScopeView({
  profiles,
  onSaveProfile,
  onDeleteProfile,
  onApplyProfileToScopeYaml,
  onNavigate,
  onLogAudit,
}: BootstrapAndScopeViewProps) {
  const [status, setStatus] = useState<BootstrapSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Scope & WAF Profile form
  const [name, setName] = useState("");
  const [programRef, setProgramRef] = useState("BUGBOUNTY-2027-01");
  const [allowedRaw, setAllowedRaw] = useState("*.lab.internal\n192.168.10.0/24");
  const [outRaw, setOutRaw] = useState("admin.lab.internal\n192.168.10.250");
  const [rateLimitRps, setRateLimitRps] = useState(2);
  const [headerName, setHeaderName] = useState("X-BugBounty-Researcher");
  const [headerValue, setHeaderValue] = useState("authorized-lab");
  const [wafNotes, setWafNotes] = useState("تجنب الطلبات المتزامنة الكثيفة — بوابة اعتماد إلزامية لأي تحقق ثقيل.");
  const [activeProfileId, setActiveProfileId] = useState<string>(profiles[0]?.id ?? "");
  const [appliedNotice, setAppliedNotice] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/bootstrap/status");
      const json = (await res.json()) as BootstrapSnapshot & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "تعذر فحص جاهزية البيئة.");
      setStatus(json);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "خطأ أثناء الاتصال بالخادم.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const handleCreateProfile = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) return;
    const allowedTargets = allowedRaw
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    const outOfScope = outRaw
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    const newProfile: ScopeWafProfile = {
      id: `scope-prof-${Date.now()}`,
      name: cleanName,
      programRef: programRef.trim() || "PROGRAM",
      allowedTargets: allowedTargets.length > 0 ? allowedTargets : ["192.168.10.0/24"],
      outOfScope,
      rateLimitRps: Math.max(1, Math.min(20, Number(rateLimitRps) || 2)),
      requiredHeaders:
        headerName.trim() && headerValue.trim()
          ? [{ name: headerName.trim(), value: headerValue.trim() }]
          : [],
      wafNotes: wafNotes.trim(),
      requiresApprovalForHeavyChecks: true,
      updatedAt: new Date().toISOString(),
    };
    onSaveProfile(newProfile);
    setActiveProfileId(newProfile.id);
    setName("");
    onLogAudit({
      actor: "human",
      action: "create_scope_waf_profile",
      decision: "info",
      target: newProfile.name,
      detail: `حفظ ملف Scope & WAF بحد معدل ${newProfile.rateLimitRps} req/s.`,
      source: "BootstrapAndScope",
    });
  };

  const handleApplyProfile = (p: ScopeWafProfile) => {
    const yaml = buildYamlFromProfile(p);
    onApplyProfileToScopeYaml(yaml, p.name);
    setActiveProfileId(p.id);
    setAppliedNotice(`تم تفعيل ملف "${p.name}" وتحديث بوابة النطاق YAML المستقلة.`);
    onLogAudit({
      actor: "scope_checker",
      action: "apply_scope_waf_profile",
      decision: "allow",
      target: p.name,
      detail: `تفعيل النطاق (${p.allowedTargets.length} مسموح، ${p.outOfScope.length} مستبعد).`,
      source: "BootstrapAndScope",
    });
    window.setTimeout(() => setAppliedNotice(null), 3500);
  };

  const activeProfile =
    profiles.find((p) => p.id === activeProfileId) ?? profiles[0] ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="rounded-2xl border border-[#1f2b3c] bg-[#0d131d] p-5 sm:p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="font-cyber text-[11px] tracking-[0.2em] text-cyan-400" dir="ltr">
            FIRST-RUN BOOTSTRAP · ARTEX 8787 · SCOPE &amp; WAF PROFILES
          </div>
          <h1 className="text-xl font-bold text-white">
            تهيئة بيئة Kali وربط ARTEX وملفات تعريف النطاق
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            يفحص هذا القسم جاهزية الأدوات المحلية وخدمة <strong>ARTEX</strong> الاختيارية على المنفذ <span className="font-mono text-cyan-300" dir="ltr">127.0.0.1:8787</span> مع وضع احتياطي محلي تلقائي، ويدير ملفات <strong>Scope &amp; WAF Profiles</strong> وتوزيع مهام التحليل الدفاعي بالتوازي دون تنفيذ أي هجوم تلقائي.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadStatus()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 text-xs text-slate-200 cursor-pointer"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" /> : <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />}
            <span>إعادة الفحص</span>
          </button>
          <a
            href="/api/conquer/bootstrap/script"
            download="bootstrap_kali.sh"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>تنزيل bootstrap_kali.sh</span>
          </a>
        </div>
      </section>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-3.5 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Environment & Service Probes */}
      {status && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-white flex items-center gap-1.5">
                <Server className="w-4 h-4 text-cyan-400" />
                بيئة التشغيل
              </span>
              <span className="font-mono text-[10px] text-cyan-300" dir="ltr">
                {status.platform} · {status.nodeVersion}
              </span>
            </div>
            <div className="text-xs font-semibold text-slate-200">
              {status.environment === "kali_or_linux_local"
                ? "تم رصد أدوات محلية على الجهاز"
                : "بيئة المعاينة السحابية (وضع التحليل السلبي)"}
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">{status.honestyNote}</p>
          </div>

          <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-white">خدمة ARTEX المحلية (8787)</span>
              <span
                className={`font-mono text-[10px] font-bold ${
                  status.artex.connected ? "text-emerald-400" : "text-amber-400"
                }`}
                dir="ltr"
              >
                {status.artex.mode.toUpperCase()}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-400" dir="ltr">
              {status.artex.endpoint}
            </div>
            <p className="text-[11px] text-slate-300 leading-relaxed">{status.artex.detail}</p>
          </div>

          <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-white">محرك Ollama المحلي (11434)</span>
              <span
                className={`font-mono text-[10px] font-bold ${
                  status.ollama.connected ? "text-emerald-400" : "text-slate-400"
                }`}
                dir="ltr"
              >
                {status.ollama.connected ? "ONLINE" : "OFFLINE"}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-400" dir="ltr">
              {status.ollama.endpoint}
            </div>
            <p className="text-[11px] text-slate-300 leading-relaxed">{status.ollama.detail}</p>
          </div>
        </div>
      )}

      {/* Tool Readiness Grid */}
      {status && (
        <section className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2.5">
            <h2 className="text-sm font-bold text-white">فحص جاهزية الأدوات المحلية (قائمة ثابتة آمنة)</h2>
            <span className="font-mono text-[10px] text-slate-500" dir="ltr">
              {status.tools.filter((t) => t.installed).length}/{status.tools.length} CLI FOUND
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-right border-collapse">
              <thead>
                <tr className="border-b border-[#1f2b3c] text-slate-400">
                  <th className="py-2 px-3">الأداة</th>
                  <th className="py-2 px-3">الدور الدفاعي</th>
                  <th className="py-2 px-3">حالة الـ CLI</th>
                  <th className="py-2 px-3">وضع التكامل الحالي</th>
                </tr>
              </thead>
              <tbody>
                {status.tools.map((t) => (
                  <tr key={t.id} className="border-b border-[#1f2b3c]/60 hover:bg-white/[0.02]">
                    <td className="py-2.5 px-3 font-semibold text-white">
                      {t.name} <span className="font-mono text-[10px] text-slate-500" dir="ltr">({t.binary})</span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{t.roleAr}</td>
                    <td className={`py-2.5 px-3 font-mono text-[11px] ${t.installed ? "text-emerald-400" : "text-amber-400"}`} dir="ltr">
                      {t.installed ? t.path : "not found"}
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-cyan-300">
                      {t.installed
                        ? "CLI متوفر (بدون تنفيذ هجومي تلقائي)"
                        : t.adapterAvailable
                        ? "محوّل تقارير سلبي جاهز"
                        : "اختياري على Kali"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Scope & WAF Profiles + Parallel Defensive Task Dispatcher */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-5 rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-[#1f2b3c] pb-3">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-bold text-white">إنشاء ملف تعريف Scope &amp; WAF</h2>
          </div>

          <form onSubmit={handleCreateProfile} className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label className="space-y-1">
                <span className="text-slate-300">اسم البرنامج / المختبر</span>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="مثال: Acme Bug Bounty"
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white focus:outline-none focus:border-cyan-500/60"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300">مرجع التصريح</span>
                <input
                  dir="ltr"
                  value={programRef}
                  onChange={(e) => setProgramRef(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 font-mono text-white focus:outline-none focus:border-cyan-500/60"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label className="space-y-1">
                <span className="text-slate-300">النطاق المسموح (سطر لكل هدف)</span>
                <textarea
                  dir="ltr"
                  rows={3}
                  value={allowedRaw}
                  onChange={(e) => setAllowedRaw(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] p-2.5 font-mono text-[11px] text-emerald-300 focus:outline-none"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300">المستبعد (Out-of-Scope)</span>
                <textarea
                  dir="ltr"
                  rows={3}
                  value={outRaw}
                  onChange={(e) => setOutRaw(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] p-2.5 font-mono text-[11px] text-red-300 focus:outline-none"
                />
              </label>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <label className="space-y-1">
                <span className="text-slate-300">الحد (req/s)</span>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={rateLimitRps}
                  onChange={(e) => setRateLimitRps(Number(e.target.value))}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2.5 py-2 font-mono text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300">اسم الترويسة</span>
                <input
                  dir="ltr"
                  value={headerName}
                  onChange={(e) => setHeaderName(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2.5 py-2 font-mono text-[11px] text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300">القيمة</span>
                <input
                  dir="ltr"
                  value={headerValue}
                  onChange={(e) => setHeaderValue(e.target.value)}
                  className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-2.5 py-2 font-mono text-[11px] text-white"
                />
              </label>
            </div>

            <label className="block space-y-1">
              <span className="text-slate-300">ملاحظات WAF وحدود الاختبار</span>
              <input
                value={wafNotes}
                onChange={(e) => setWafNotes(e.target.value)}
                className="w-full rounded-lg border border-[#1f2b3c] bg-[#070b11] px-3 py-2 text-white"
              />
            </label>

            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-1.5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              <span>حفظ ملف التعريف</span>
            </button>
          </form>
        </section>

        <section className="xl:col-span-7 space-y-5">
          {/* Saved Profiles */}
          <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2.5">
              <h2 className="text-sm font-bold text-white">ملفات Scope &amp; WAF المحفوظة ({profiles.length})</h2>
              <span className="text-[11px] text-slate-400">تطبيق فوري على YAML Scope Gate</span>
            </div>

            {appliedNotice && (
              <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/25 px-3 py-2 text-xs text-emerald-200 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{appliedNotice}</span>
              </div>
            )}

            <div className="space-y-2.5 max-h-60 overflow-y-auto">
              {profiles.length === 0 ? (
                <div className="py-6 text-center text-xs text-slate-500">
                  لا توجد ملفات تعريف بعد. أضف أول ملف نطاق للتحكم في حدود المعدل والقوائم المستبعدة.
                </div>
              ) : (
                profiles.map((p) => (
                  <div
                    key={p.id}
                    className={`rounded-lg border p-3.5 text-xs space-y-2 ${
                      p.id === activeProfile?.id
                        ? "border-cyan-500/60 bg-cyan-950/15"
                        : "border-[#1f2b3c] bg-[#070b11]"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-bold text-white">{p.name}</span>
                        <span className="font-mono text-[10px] text-slate-500 mr-2" dir="ltr">
                          {p.programRef} · {p.rateLimitRps} req/s
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleApplyProfile(p)}
                          className="px-2.5 py-1 rounded border border-cyan-500/40 bg-cyan-950/40 hover:bg-cyan-900/50 text-[11px] text-cyan-200 font-semibold cursor-pointer"
                        >
                          تفعيل في Scope Gate
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteProfile(p.id)}
                          aria-label="حذف ملف التعريف"
                          className="text-slate-500 hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 truncate" dir="ltr">
                      ALLOW: {p.allowedTargets.join(", ")} | OUT: {p.outOfScope.join(", ") || "none"}
                    </div>
                    {p.wafNotes && <div className="text-[11px] text-slate-400">{p.wafNotes}</div>}
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Parallel Defensive Task Dispatcher + Approval Gate */}
          <div className="rounded-xl border border-[#1f2b3c] bg-[#0d131d] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[#1f2b3c] pb-2.5">
              <div className="flex items-center gap-2">
                <Workflow className="w-4 h-4 text-red-500" />
                <h2 className="text-sm font-bold text-white">توزيع المهام الدفاعية المتوازية (بعد اعتماد النطاق)</h2>
              </div>
              <span className="inline-flex items-center gap-1 text-[10px] text-amber-400">
                <Lock className="w-3 h-3" />
                بوابة اعتماد بشرية
              </span>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              تُوزَّع مهام التحليل السلبي على ثلاثة مسارات منفصلة، مع حجب أي عملية هجومية أو تحقق ثقيل خلف موافقة بشرية صريحة.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <button
                type="button"
                onClick={() => onNavigate({ type: "tab", tab: "network" })}
                className="text-right rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3 space-y-1 cursor-pointer"
              >
                <div className="font-bold text-white">01. الاستطلاع والشبكة</div>
                <div className="text-[11px] text-slate-400">استيراد Nmap ومقارنة خط الأساس ضمن النطاق.</div>
              </button>
              <button
                type="button"
                onClick={() =>
                  onNavigate({ type: "pentest_adapter", adapterId: "nuclei" as PentestAdapterId })
                }
                className="text-right rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3 space-y-1 cursor-pointer"
              >
                <div className="font-bold text-white">02. تقارير الثغرات والقوالب</div>
                <div className="text-[11px] text-slate-400">استيراد Nuclei وSQLmap وMetasploit ببصمة SHA-256.</div>
              </button>
              <button
                type="button"
                onClick={() =>
                  onNavigate({ type: "pentest_adapter", adapterId: "ffuf" as PentestAdapterId })
                }
                className="text-right rounded-lg border border-[#1f2b3c] bg-[#070b11] hover:border-cyan-500/50 p-3 space-y-1 cursor-pointer"
              >
                <div className="font-bold text-white">03. المسارات والترويسات</div>
                <div className="text-[11px] text-slate-400">تحليل FFUF وإبراز الملفات الحساسة سلبياً.</div>
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
