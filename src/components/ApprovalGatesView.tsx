import { useMemo, useState } from "react";
import {
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  RISK_LABELS,
  STATUS_LABELS,
  type AssetNode,
  type ExplorationNode,
  type ExplorationStatus,
  type ScopePolicy,
} from "../types/artex";
import { CodeBlock } from "./CodeBlock";

interface ApprovalGatesViewProps {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  onUpdatePolicy: (policy: ScopePolicy) => void;
  onReevaluateAll: () => void;
  onUpdateExplorationStatus: (
    id: string,
    status: ExplorationStatus,
    reason?: string
  ) => void;
  onDeleteExploration: (id: string) => void;
  onOpenEvidence: (assetId: string, explorationId: string) => void;
}

type StatusFilter = "all" | ExplorationStatus;

const STATUS_COLOR: Record<ExplorationStatus, string> = {
  pending: "text-amber-300",
  approved: "text-sky-300",
  completed: "text-emerald-300",
  rejected: "text-slate-400",
  blocked: "text-red-300",
};

export function ApprovalGatesView({
  policy,
  assets,
  explorations,
  onUpdatePolicy,
  onReevaluateAll,
  onUpdateExplorationStatus,
  onDeleteExploration,
  onOpenEvidence,
}: ApprovalGatesViewProps) {
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [rejectDrafts, setRejectDrafts] = useState<Record<string, string>>({});
  const [allowedText, setAllowedText] = useState(
    policy.allowedTargets.join("\n")
  );
  const [deniedText, setDeniedText] = useState(policy.deniedTargets.join("\n"));
  const [prefixesText, setPrefixesText] = useState(
    policy.allowedCommandPrefixes.join("\n")
  );
  const [savedNotice, setSavedNotice] = useState(false);

  const assetMap = useMemo(
    () => new Map(assets.map((a) => [a.id, a])),
    [assets]
  );

  const filtered = useMemo(() => {
    if (filter === "all") return explorations;
    return explorations.filter((e) => e.status === filter);
  }, [explorations, filter]);

  const counts = useMemo(
    () => ({
      all: explorations.length,
      pending: explorations.filter((e) => e.status === "pending").length,
      approved: explorations.filter((e) => e.status === "approved").length,
      completed: explorations.filter((e) => e.status === "completed").length,
      rejected: explorations.filter((e) => e.status === "rejected").length,
      blocked: explorations.filter((e) => e.status === "blocked").length,
    }),
    [explorations]
  );

  const handleSaveRules = (e: React.FormEvent) => {
    e.preventDefault();
    const parseLines = (txt: string) =>
      txt
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);

    onUpdatePolicy({
      ...policy,
      allowedTargets: parseLines(allowedText),
      deniedTargets: parseLines(deniedText),
      allowedCommandPrefixes: parseLines(prefixesText),
    });
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2000);
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Approval Queue */}
      <section className="xl:col-span-7 space-y-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-lg font-bold text-white">
                طابور بوابات الموافقة البشرية
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                أي مهمة يولدها المخطّط الذكي تمر هنا للمراجعة البشرية وفحص قواعد
                النطاق قبل التنفيذ.
              </p>
            </div>
            <button
              type="button"
              onClick={onReevaluateAll}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
              <span>إعادة فحص النطاق</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800">
            {(
              [
                { id: "all", label: "الكل", count: counts.all },
                { id: "pending", label: "معلقة", count: counts.pending },
                { id: "approved", label: "معتمدة", count: counts.approved },
                { id: "completed", label: "مكتملة", count: counts.completed },
                { id: "blocked", label: "محظورة", count: counts.blocked },
                { id: "rejected", label: "مرفوضة", count: counts.rejected },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  filter === tab.id
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {tab.label}{" "}
                <span className="font-mono tabular-nums text-slate-500 mr-1">
                  {tab.count}
                </span>
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-10 text-center text-sm text-slate-400">
            لا توجد مهام في هذا التصنيف حالياً.
          </div>
        ) : (
          <div className="space-y-4">
            {filtered.map((node) => {
              const asset = assetMap.get(node.anchorAssetId);
              return (
                <article
                  key={node.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className={`font-medium ${STATUS_COLOR[node.status]}`}>
                          {STATUS_LABELS[node.status]}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-400">
                          الخطورة: {RISK_LABELS[node.riskLevel]}
                        </span>
                        {asset && (
                          <>
                            <span className="text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span
                              dir="ltr"
                              className="font-mono text-slate-300"
                            >
                              {asset.value}
                            </span>
                          </>
                        )}
                      </div>
                      <h2 className="text-base font-semibold text-white">
                        {node.title}
                      </h2>
                    </div>

                    <button
                      type="button"
                      onClick={() => onDeleteExploration(node.id)}
                      className="p-1.5 rounded border border-slate-800 text-slate-500 hover:text-red-300 hover:border-red-500/40 cursor-pointer"
                      aria-label="حذف المهمة"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <p className="text-sm text-slate-300 leading-relaxed">
                    {node.rationale}
                  </p>

                  <div className="text-xs text-slate-300 bg-slate-950/70 border border-slate-800 rounded-lg p-3 flex items-start gap-2">
                    {node.status === "blocked" ? (
                      <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                    ) : (
                      <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                    )}
                    <span>{node.guardrailReason}</span>
                  </div>

                  {node.suggestedCheck && (
                    <CodeBlock code={node.suggestedCheck} compact />
                  )}

                  {node.status !== "blocked" && (
                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-2 border-t border-slate-800/90">
                      <input
                        type="text"
                        value={rejectDrafts[node.id] ?? ""}
                        onChange={(e) =>
                          setRejectDrafts((prev) => ({
                            ...prev,
                            [node.id]: e.target.value,
                          }))
                        }
                        placeholder="سبب الرفض أو ملاحظة المشغّل (اختياري)..."
                        className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                      />
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() =>
                            onUpdateExplorationStatus(
                              node.id,
                              "approved",
                              rejectDrafts[node.id]?.trim() ||
                                "معتمد من المشغّل البشري"
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>موافقة</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onUpdateExplorationStatus(
                              node.id,
                              "rejected",
                              rejectDrafts[node.id]?.trim() ||
                                "تم الرفض يدوياً بواسطة المشغّل"
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium cursor-pointer whitespace-nowrap"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          <span>رفض</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onOpenEvidence(node.anchorAssetId, node.id)
                          }
                          className="px-3 py-2 rounded-lg bg-sky-500/15 border border-sky-500/40 hover:bg-sky-500/25 text-sky-200 text-xs font-medium cursor-pointer whitespace-nowrap"
                        >
                          إرفاق دليل
                        </button>
                      </div>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Scope Policy & Guardrails Editor */}
      <aside className="xl:col-span-5 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-5">
        <div className="space-y-1 border-b border-slate-800 pb-3">
          <h2 className="text-base font-semibold text-white">
            سياسة النطاق وقواعد الأمان (Guardrails)
          </h2>
          <p className="text-xs text-slate-400">
            قواعد المنع لها الأولوية القصوى وتُطبق آلياً على كل أصل أو مهمة.
          </p>
        </div>

        <form onSubmit={handleSaveRules} className="space-y-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">
              اسم التقييم / المختبر
            </label>
            <input
              type="text"
              value={policy.engagementName}
              onChange={(e) =>
                onUpdatePolicy({ ...policy, engagementName: e.target.value })
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">
              الهدف الرئيسي (يُرسل إلى المخطّط الذكي)
            </label>
            <textarea
              rows={3}
              value={policy.objective}
              onChange={(e) =>
                onUpdatePolicy({ ...policy, objective: e.target.value })
              }
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 leading-relaxed focus:outline-none focus:border-sky-500 resize-none"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-emerald-300">
              النطاق المسموح (Allow Scope — سطر لكل هدف)
            </label>
            <textarea
              dir="ltr"
              rows={3}
              value={allowedText}
              onChange={(e) => setAllowedText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-red-300">
              قائمة المنع الصريحة (Deny List — سطر لكل قاعدة)
            </label>
            <textarea
              dir="ltr"
              rows={3}
              value={deniedText}
              onChange={(e) => setDeniedText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 font-mono focus:outline-none focus:border-red-500/60"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">
              بادئات الأوامر المسموح بها (argv-prefix)
            </label>
            <textarea
              dir="ltr"
              rows={3}
              value={prefixesText}
              onChange={(e) => setPrefixesText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="block text-xs text-slate-400">
                أقصى عدد جولات (Turns)
              </label>
              <input
                type="number"
                min={5}
                max={100}
                value={policy.maxTurns}
                onChange={(e) =>
                  onUpdatePolicy({
                    ...policy,
                    maxTurns: Number(e.target.value) || 25,
                  })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs text-slate-400">
                ميزانية الرموز (Tokens)
              </label>
              <input
                type="number"
                step={10000}
                min={10000}
                max={500000}
                value={policy.tokenBudget}
                onChange={(e) =>
                  onUpdatePolicy({
                    ...policy,
                    tokenBudget: Number(e.target.value) || 120000,
                  })
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-slate-800 text-xs text-slate-300">
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.requireApprovalForAll}
                onChange={(e) =>
                  onUpdatePolicy({
                    ...policy,
                    requireApprovalForAll: e.target.checked,
                  })
                }
                className="rounded border-slate-600 bg-slate-950 accent-sky-500"
              />
              <span>إلزام الموافقة البشرية لكل المهام الجديدة</span>
            </label>
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.requireApprovalForMedium}
                onChange={(e) =>
                  onUpdatePolicy({
                    ...policy,
                    requireApprovalForMedium: e.target.checked,
                  })
                }
                className="rounded border-slate-600 bg-slate-950 accent-sky-500"
              />
              <span>تفعيل المراجعة الإلزامية للمهام متوسطة الخطورة</span>
            </label>
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.promptInjectionGuard}
                onChange={(e) =>
                  onUpdatePolicy({
                    ...policy,
                    promptInjectionGuard: e.target.checked,
                  })
                }
                className="rounded border-slate-600 bg-slate-950 accent-sky-500"
              />
              <span>تفعيل عزل حقن التعليمات على مخرجات HTTP والأدلة</span>
            </label>
          </div>

          <div className="flex items-center justify-between gap-3 pt-2">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold cursor-pointer"
            >
              حفظ وتطبيق القواعد
            </button>
            {savedNotice && (
              <span className="text-xs text-emerald-300">
                تم حفظ السياسة محلياً
              </span>
            )}
          </div>
        </form>
      </aside>
    </div>
  );
}
