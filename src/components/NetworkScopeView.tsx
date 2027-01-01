import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Network,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import { SAMPLE_NMAP_LAB } from "../data/conquerKnowledge";
import type {
  AssetNode,
  ExplorationNode,
  ScopePolicy,
} from "../types/artex";
import type {
  AuditLogEntry,
  NmapHostRecord,
  ParsedYamlScope,
  ScopeCheckResult,
} from "../types/conquer";
import {
  evaluateIndependentScope,
  parseNmapOutput,
} from "../utils/securityGuards";
import type { SecurityBaseline } from "../types/expansion";
import { ApprovalGatesView } from "./ApprovalGatesView";
import { BaselineDriftView } from "./BaselineDriftView";
import { DualGraphView } from "./DualGraphView";
import { MarkdownViewer } from "./MarkdownViewer";

type NetworkSubTab = "nmap" | "drift" | "yaml" | "graph" | "approvals";

interface NetworkScopeViewProps {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  nmapHosts: NmapHostRecord[];
  baseline: SecurityBaseline | null;
  onSaveBaseline: (b: SecurityBaseline) => void;
  scopeYaml: string;
  parsedScope: ParsedYamlScope;
  onUpdateScopeYaml: (yaml: string) => void;
  onSetNmapHosts: (hosts: NmapHostRecord[]) => void;
  onUpdatePolicy: (policy: ScopePolicy) => void;
  onAddAsset: (asset: AssetNode) => void;
  onDeleteAsset: (id: string) => void;
  onAddExplorations: (nodes: ExplorationNode[]) => void;
  onUpdateExplorationStatus: (
    id: string,
    status: ExplorationNode["status"],
    reason?: string
  ) => void;
  onDeleteExploration: (id: string) => void;
  onReevaluateAll: () => void;
  onInspectEvidence: (assetId: string, explorationId?: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
  evidencesCount?: number;
  onOpenBrakes?: () => void;
}

export function NetworkScopeView({
  policy,
  assets,
  explorations,
  nmapHosts,
  baseline,
  onSaveBaseline,
  scopeYaml,
  parsedScope,
  onUpdateScopeYaml,
  onSetNmapHosts,
  onUpdatePolicy,
  onAddAsset,
  onDeleteAsset,
  onAddExplorations,
  onUpdateExplorationStatus,
  onDeleteExploration,
  onReevaluateAll,
  onInspectEvidence,
  onLogAudit,
  evidencesCount = 0,
  onOpenBrakes,
}: NetworkScopeViewProps) {
  const [subTab, setSubTab] = useState<NetworkSubTab>("nmap");
  const [rawNmap, setRawNmap] = useState(SAMPLE_NMAP_LAB);
  const [nmapInsight, setNmapInsight] = useState<string>("");
  const [nmapLoading, setNmapLoading] = useState(false);
  const [nmapError, setNmapError] = useState<string | null>(null);
  const [pushedCount, setPushedCount] = useState<number | null>(null);

  // Independent YAML Scope Tester state
  const [testInput, setTestInput] = useState("nmap -sV -T3 192.168.10.10");
  const [lastResult, setLastResult] = useState<ScopeCheckResult | null>(null);

  const handleParseNmap = () => {
    const hosts = parseNmapOutput(rawNmap);
    onSetNmapHosts(hosts);
    setPushedCount(null);
    onLogAudit({
      actor: "parser",
      action: "parse_nmap",
      decision: hosts.length > 0 ? "info" : "warn",
      target: `${hosts.length} hosts`,
      detail: `تم تحليل مخرجات Nmap حتمياً (${hosts.reduce(
        (acc, h) => acc + h.ports.length,
        0
      )} منفذ).`,
      source: "NmapParser",
    });
  };

  const handlePushHostsToGraph = () => {
    let added = 0;
    const existing = new Set(assets.map((a) => a.value.toLowerCase()));
    nmapHosts.forEach((h) => {
      if (!existing.has(h.ip.toLowerCase())) {
        const res = evaluateIndependentScope(h.ip, parsedScope);
        onAddAsset({
          id: `asset-nmap-${h.ip.replace(/[^a-zA-Z0-9]/g, "-")}-${Date.now()}-${added}`,
          type: "ip",
          value: h.ip,
          label: h.hostname ? `${h.hostname} (${h.ip})` : h.ip,
          parentId: assets[0]?.id ?? null,
          metadata: `Nmap · ${h.ports.length} منفذ · OS: ${h.osGuess}`,
          inScope: res.allowed,
          createdAt: new Date().toISOString(),
        });
        added += 1;
      }
    });
    setPushedCount(added);
    onLogAudit({
      actor: "system",
      action: "push_nmap_to_artex",
      decision: "info",
      target: `${added} assets`,
      detail: "دفع مضيفات Nmap المحللة إلى خريطة الأصول المزدوجة.",
      source: "NetworkScopeView",
    });
  };

  const handleRequestNmapInsight = async () => {
    if (nmapHosts.length === 0 || nmapLoading) return;
    setNmapLoading(true);
    setNmapError(null);
    try {
      const res = await fetch("/api/conquer/nmap-insight", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hosts: nmapHosts }),
      });
      const data = (await res.json()) as { error?: string; insight?: string };
      if (!res.ok) throw new Error(data.error ?? "تعذر توليد التقييم الدفاعي.");
      setNmapInsight(data.insight ?? "");
    } catch (err: unknown) {
      setNmapError(
        err instanceof Error ? err.message : "خطأ في الاتصال بالخادم."
      );
    } finally {
      setNmapLoading(false);
    }
  };

  const handleTestScope = (sample?: string) => {
    const val = sample ?? testInput;
    if (sample) setTestInput(sample);
    const res = evaluateIndependentScope(val, parsedScope);
    setLastResult(res);
    onLogAudit({
      actor: "scope_checker",
      action: "manual_scope_test",
      decision: res.decision,
      target: res.extractedTargets.join(", ") || val.slice(0, 40),
      detail: res.reason,
      source: "YamlScopeChecker",
    });
  };

  const subTabs: Array<{ id: NetworkSubTab; label: string }> = [
    { id: "nmap", label: "محلل Nmap" },
    { id: "drift", label: "خط الأساس والانحراف" },
    { id: "yaml", label: "فاحص النطاق YAML" },
    { id: "graph", label: "خريطة ARTEX المزدوجة" },
    { id: "approvals", label: "بوابات الموافقة" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#232834] pb-4">
        <div>
          <h1 className="text-xl font-bold text-white">
            ذكاء الشبكة وفاحص النطاق المستقل
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            تحليل حتمي لمخرجات Nmap · حوكمة YAML خارج النموذج اللغوي · خريطة ARTEX وبوابات الموافقة البشرية.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#0A0C10] border border-[#232834]">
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
      </div>

      {subTab === "nmap" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Network className="w-4 h-4 text-red-500" />
                  <h2 className="text-sm font-semibold text-white">
                    إدخال مخرجات Nmap (XML أو نص)
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => setRawNmap(SAMPLE_NMAP_LAB)}
                  className="text-[11px] text-red-400 hover:text-red-300 cursor-pointer"
                >
                  تحميل المختبر الافتراضي
                </button>
              </div>

              <textarea
                dir="ltr"
                value={rawNmap}
                onChange={(e) => setRawNmap(e.target.value)}
                rows={12}
                className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 font-mono text-[11px] text-slate-200 leading-relaxed focus:outline-none focus:border-red-500/60"
                placeholder="Paste Nmap XML (<nmaprun>...) or text output here..."
              />

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleParseNmap}
                  className="flex-1 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer"
                >
                  تحليل المخرجات حتمياً
                </button>
                <button
                  type="button"
                  onClick={handlePushHostsToGraph}
                  disabled={nmapHosts.length === 0}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 disabled:text-slate-600 text-slate-200 text-xs font-medium cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>دفع لخريطة ARTEX</span>
                </button>
              </div>
              {pushedCount !== null && (
                <div className="text-[11px] text-emerald-400">
                  تمت إضافة {pushedCount} مضيف جديد إلى خريطة الأصول.
                </div>
              )}
            </section>

            <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232834] pb-3">
                <h2 className="text-sm font-semibold text-white">
                  المضيفات والمنافذ المكتشفة ({nmapHosts.length})
                </h2>
                <button
                  type="button"
                  onClick={handleRequestNmapInsight}
                  disabled={nmapHosts.length === 0 || nmapLoading}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-red-500/40 bg-red-600/15 hover:bg-red-600/25 disabled:opacity-40 text-red-200 text-xs font-medium cursor-pointer"
                >
                  {nmapLoading ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5" />
                  )}
                  <span>تقييم دفاعي بالذكاء الاصطناعي</span>
                </button>
              </div>

              {nmapHosts.length === 0 ? (
                <div className="py-12 text-center text-xs text-slate-500">
                  اضغط «تحليل المخرجات حتمياً» لعرض المضيفات والمنافذ وتصنيف الخطورة.
                </div>
              ) : (
                <div className="space-y-4 max-h-[420px] overflow-y-auto">
                  {nmapHosts.map((host) => (
                    <div
                      key={host.id}
                      className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="font-mono text-white font-semibold" dir="ltr">
                          {host.hostname ? `${host.hostname} · ${host.ip}` : host.ip}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {host.osGuess} · أعلى خطر:{" "}
                          <span
                            className={
                              host.highestRisk === "high"
                                ? "text-red-400"
                                : host.highestRisk === "medium"
                                ? "text-amber-400"
                                : "text-emerald-400"
                            }
                          >
                            {host.highestRisk.toUpperCase()}
                          </span>
                        </div>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-[11px] text-right border-collapse">
                          <thead>
                            <tr className="border-b border-[#232834] text-slate-500">
                              <th className="py-1.5 px-2">المنفذ</th>
                              <th className="py-1.5 px-2">الخدمة والإصدار</th>
                              <th className="py-1.5 px-2">التصنيف</th>
                              <th className="py-1.5 px-2">ملاحظة دفاعية</th>
                            </tr>
                          </thead>
                          <tbody>
                            {host.ports.map((p) => (
                              <tr
                                key={`${host.id}-${p.port}-${p.protocol}`}
                                className="border-b border-[#232834]/50"
                              >
                                <td className="py-2 px-2 font-mono text-white" dir="ltr">
                                  {p.port}/{p.protocol}
                                </td>
                                <td className="py-2 px-2 font-mono text-slate-300" dir="ltr">
                                  {p.service} {p.version}
                                </td>
                                <td
                                  className={`py-2 px-2 font-mono ${
                                    p.riskLevel === "high"
                                      ? "text-red-400"
                                      : p.riskLevel === "medium"
                                      ? "text-amber-400"
                                      : "text-emerald-400"
                                  }`}
                                >
                                  {p.riskLevel}
                                </td>
                                <td className="py-2 px-2 text-slate-400">
                                  {p.riskNote}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="text-[11px] text-slate-500">
                تنبيه: وجود منفذ مفتوح أو إصدار برنامج لا يُعد إثباتاً نهائياً لوجود ثغرة دون تحقق مستقل.
              </div>
            </section>
          </div>

          {nmapError && (
            <div className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
              <span>{nmapError}</span>
            </div>
          )}

          {nmapInsight && (
            <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">
                التقييم الدفاعي لمخرجات الشبكة
              </h3>
              <MarkdownViewer markdown={nmapInsight} />
            </section>
          )}
        </div>
      )}

      {subTab === "yaml" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <section className="xl:col-span-6 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">
                ملف نطاق YAML المستقل (Fail-Closed)
              </h2>
              <span
                className={`text-[11px] font-mono ${
                  parsedScope.parseErrors.length === 0
                    ? "text-emerald-400"
                    : "text-red-400"
                }`}
              >
                {parsedScope.parseErrors.length === 0
                  ? "YAML VALID"
                  : `${parsedScope.parseErrors.length} ERROR`}
              </span>
            </div>
            <textarea
              dir="ltr"
              value={scopeYaml}
              onChange={(e) => onUpdateScopeYaml(e.target.value)}
              rows={18}
              className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3.5 font-mono text-xs text-slate-200 leading-relaxed focus:outline-none focus:border-red-500/60"
            />
            {parsedScope.parseErrors.length > 0 && (
              <div className="text-xs text-red-400 space-y-1">
                {parsedScope.parseErrors.map((err) => (
                  <div key={err}>• {err}</div>
                ))}
              </div>
            )}
          </section>

          <section className="xl:col-span-6 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">
              مختبر فحص الأهداف والأوامر (خارج النموذج اللغوي)
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              يتحقق هذا المحرك الحتمي من صحة YAML، صلاحية التاريخ، ساعات العمل،
              منع تسلسل الأوامر، قائمة المنع، بادئات الأوامر، والنطاق المسموح.
            </p>
            <input
              dir="ltr"
              value={testInput}
              onChange={(e) => setTestInput(e.target.value)}
              className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2.5 font-mono text-xs text-white focus:outline-none focus:border-red-500/60"
            />
            <div className="flex flex-wrap gap-2 text-[11px]">
              {[
                { label: "مسموح: Nmap Lab", cmd: "nmap -sV -T3 192.168.10.10" },
                { label: "محظور: Deny List", cmd: "curl -I https://billing.lab.internal" },
                { label: "محظور: Shell Chain", cmd: "curl -I https://lab.internal && rm -rf /" },
                { label: "خارج النطاق", cmd: "curl -I https://example.org" },
              ].map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => handleTestScope(s.cmd)}
                  className="px-2.5 py-1 rounded border border-[#232834] hover:border-red-500/50 text-slate-300 cursor-pointer"
                >
                  {s.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => handleTestScope()}
              className="w-full py-2.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer"
            >
              تشغيل فحص النطاق المستقل
            </button>

            {lastResult && (
              <div className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-3">
                <div className="flex items-center justify-between text-sm font-semibold">
                  <span
                    className={`inline-flex items-center gap-2 ${
                      lastResult.allowed ? "text-emerald-400" : "text-red-400"
                    }`}
                  >
                    {lastResult.allowed ? (
                      <ShieldCheck className="w-4 h-4" />
                    ) : (
                      <ShieldAlert className="w-4 h-4" />
                    )}
                    {lastResult.allowed ? "مسموح (ALLOW)" : "مرفوض (DENY)"}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500" dir="ltr">
                    {lastResult.timestamp.slice(11, 19)} UTC
                  </span>
                </div>
                <div className="text-xs text-slate-300">{lastResult.reason}</div>
                <div className="space-y-2 pt-2 border-t border-[#232834]">
                  {lastResult.checks.map((c) => (
                    <div
                      key={c.rule}
                      className="flex items-start justify-between gap-3 text-[11px]"
                    >
                      <div className="flex items-center gap-1.5 text-slate-200">
                        {c.passed ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                        )}
                        <span>{c.rule}</span>
                      </div>
                      <span className="text-slate-400 text-left">{c.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {subTab === "graph" && (
        <DualGraphView
          policy={policy}
          assets={assets}
          explorations={explorations}
          onAddAsset={onAddAsset}
          onDeleteAsset={onDeleteAsset}
          onAddExplorations={onAddExplorations}
          onUpdateExplorationStatus={onUpdateExplorationStatus}
          onInspectEvidenceForAsset={onInspectEvidence}
          onGoToApprovals={() => setSubTab("approvals")}
          evidencesCount={evidencesCount}
          onOpenBrakes={onOpenBrakes}
        />
      )}

      {subTab === "drift" && (
        <BaselineDriftView
          currentHosts={nmapHosts}
          baseline={baseline}
          onSaveBaseline={onSaveBaseline}
          onLogAudit={onLogAudit}
        />
      )}

      {subTab === "approvals" && (
        <ApprovalGatesView
          policy={policy}
          assets={assets}
          explorations={explorations}
          onUpdatePolicy={onUpdatePolicy}
          onReevaluateAll={onReevaluateAll}
          onUpdateExplorationStatus={onUpdateExplorationStatus}
          onDeleteExploration={onDeleteExploration}
          onOpenEvidence={onInspectEvidence}
        />
      )}
    </div>
  );
}
