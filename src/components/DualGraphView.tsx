import { useMemo, useState } from "react";
import {
  AlertCircle,
  GitBranch,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  ASSET_TYPE_LABELS,
  RISK_LABELS,
  STATUS_LABELS,
  evaluateScopeGuardrail,
  type AssetNode,
  type AssetType,
  type ExplorationNode,
  type RiskLevel,
  type ScopePolicy,
} from "../types/artex";
import { CodeBlock } from "./CodeBlock";

interface DualGraphViewProps {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  onAddAsset: (asset: AssetNode) => void;
  onDeleteAsset: (id: string) => void;
  onAddExplorations: (nodes: ExplorationNode[]) => void;
  onUpdateExplorationStatus: (
    id: string,
    status: ExplorationNode["status"],
    reason?: string
  ) => void;
  onInspectEvidenceForAsset: (assetId: string, explorationId?: string) => void;
  onGoToApprovals: () => void;
  evidencesCount?: number;
  onOpenBrakes?: () => void;
}

const STATUS_STROKE: Record<ExplorationNode["status"], string> = {
  pending: "#F59E0B",
  approved: "#38BDF8",
  completed: "#10B981",
  rejected: "#64748B",
  blocked: "#EF4444",
};

const STATUS_TEXT_CLASS: Record<ExplorationNode["status"], string> = {
  pending: "text-amber-300",
  approved: "text-sky-300",
  completed: "text-emerald-300",
  rejected: "text-slate-400",
  blocked: "text-red-300",
};

export function DualGraphView({
  policy,
  assets,
  explorations,
  onAddAsset,
  onDeleteAsset,
  onAddExplorations,
  onUpdateExplorationStatus,
  onInspectEvidenceForAsset,
  onGoToApprovals,
  evidencesCount = 0,
  onOpenBrakes,
}: DualGraphViewProps) {
  const [selectedKind, setSelectedKind] = useState<"asset" | "exploration">(
    "asset"
  );
  const [selectedId, setSelectedId] = useState<string>(assets[0]?.id ?? "");
  const [zoom, setZoom] = useState(1);
  const [showAddAsset, setShowAddAsset] = useState(false);

  const [newAssetType, setNewAssetType] = useState<AssetType>("subdomain");
  const [newAssetValue, setNewAssetValue] = useState("");
  const [newAssetParent, setNewAssetParent] = useState<string>(
    assets[0]?.id ?? ""
  );
  const [newAssetMeta, setNewAssetMeta] = useState("");

  const [planLoading, setPlanLoading] = useState(false);
  const [planError, setPlanError] = useState<string | null>(null);
  const [lastPlanSummary, setLastPlanSummary] = useState<string | null>(null);

  const stats = useMemo(() => {
    const inScope = assets.filter((a) => a.inScope).length;
    const pending = explorations.filter((e) => e.status === "pending").length;
    const approved = explorations.filter(
      (e) => e.status === "approved" || e.status === "completed"
    ).length;
    const blocked = explorations.filter((e) => e.status === "blocked").length;
    return { inScope, pending, approved, blocked };
  }, [assets, explorations]);

  // Deterministic node layout inside SVG Dual-Graph canvas
  const layout = useMemo(() => {
    const svgWidth = 860;
    const assetX = 520;
    const expX = 40;
    const cardW = 290;
    const cardH = 68;
    const gapY = 22;
    const startY = 76;

    const assetPositions = new Map<string, { x: number; y: number }>();
    assets.forEach((a, i) => {
      assetPositions.set(a.id, {
        x: assetX,
        y: startY + i * (cardH + gapY),
      });
    });

    const expPositions = new Map<string, { x: number; y: number }>();
    explorations.forEach((e, i) => {
      expPositions.set(e.id, {
        x: expX,
        y: startY + i * (cardH + gapY),
      });
    });

    const maxRows = Math.max(assets.length, explorations.length, 3);
    const svgHeight = Math.max(430, startY + maxRows * (cardH + gapY) + 40);

    return { svgWidth, svgHeight, cardW, cardH, assetPositions, expPositions };
  }, [assets, explorations]);

  const selectedAsset =
    selectedKind === "asset"
      ? assets.find((a) => a.id === selectedId) ?? assets[0] ?? null
      : null;
  const selectedExp =
    selectedKind === "exploration"
      ? explorations.find((e) => e.id === selectedId) ?? null
      : null;

  const handleCreateAsset = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanVal = newAssetValue.trim();
    if (!cleanVal) return;

    const check = evaluateScopeGuardrail(cleanVal, "", "low", policy);
    const asset: AssetNode = {
      id: `asset-${Date.now()}`,
      type: newAssetType,
      value: cleanVal,
      label: cleanVal,
      parentId: newAssetParent || null,
      metadata:
        newAssetMeta.trim() ||
        (check.inScope ? "أصل مضاف داخل النطاق" : check.reason),
      inScope: check.inScope,
      createdAt: new Date().toISOString(),
    };

    onAddAsset(asset);
    setSelectedKind("asset");
    setSelectedId(asset.id);
    setNewAssetValue("");
    setNewAssetMeta("");
    setShowAddAsset(false);
  };

  const handleGeneratePlan = async () => {
    if (planLoading) return;
    setPlanLoading(true);
    setPlanError(null);
    setLastPlanSummary(null);

    try {
      const res = await fetch("/api/artex/plan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          objective: policy.objective,
          allowedTargets: policy.allowedTargets,
          deniedTargets: policy.deniedTargets,
          assets: assets.map((a) => ({
            id: a.id,
            value: a.value,
            type: a.type,
            inScope: a.inScope,
          })),
        }),
      });

      const data = (await res.json()) as {
        error?: string;
        planSummary?: string;
        intents?: Array<{
          title?: string;
          anchorAssetId?: string;
          targetValue?: string;
          rationale?: string;
          suggestedCheck?: string;
          riskLevel?: string;
        }>;
      };

      if (!res.ok) {
        throw new Error(data.error ?? "تعذر تشغيل المخطّط الذكي.");
      }

      const rawIntents = Array.isArray(data.intents) ? data.intents : [];
      if (rawIntents.length === 0) {
        throw new Error("لم يُرجع المخطّط أي مهام جديدة لهذا الهدف.");
      }

      const now = new Date().toISOString();
      const validIds = new Set(assets.map((a) => a.id));
      const fallbackAssetId = assets[0]?.id ?? "";

      const mapped: ExplorationNode[] = rawIntents.map((intent, idx) => {
        const risk: RiskLevel =
          intent.riskLevel === "high" || intent.riskLevel === "medium"
            ? intent.riskLevel
            : "low";
        const anchorId =
          intent.anchorAssetId && validIds.has(intent.anchorAssetId)
            ? intent.anchorAssetId
            : fallbackAssetId;
        const anchorAsset = assets.find((a) => a.id === anchorId);
        const targetVal = intent.targetValue || anchorAsset?.value || "";
        const suggested = intent.suggestedCheck || "";
        const guard = evaluateScopeGuardrail(targetVal, suggested, risk, policy);

        return {
          id: `exp-ai-${Date.now()}-${idx}`,
          anchorAssetId: anchorId,
          parentIntentId: null,
          title: intent.title?.trim() || "مهمة تحقق مقترحة",
          rationale: intent.rationale?.trim() || "تم اقتراحها بواسطة المخطّط الذكي.",
          suggestedCheck: suggested,
          riskLevel: risk,
          status: guard.defaultStatus,
          guardrailReason: guard.reason,
          createdBy: "planner",
          modelTier: "planner",
          createdAt: now,
        };
      });

      onAddExplorations(mapped);
      setLastPlanSummary(
        data.planSummary ?? `تمت إضافة ${mapped.length} مهام جديدة إلى خريطة الاستكشاف.`
      );
      setSelectedKind("exploration");
      setSelectedId(mapped[0].id);
    } catch (err: unknown) {
      setPlanError(
        err instanceof Error ? err.message : "حدث خطأ أثناء الاتصال بالمخطّط."
      );
    } finally {
      setPlanLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Compact Workspace Summary Strip (Zero-Pill, Hairline Dividers) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x lg:divide-x-reverse divide-slate-800">
        <div className="p-4 sm:p-5 space-y-1">
          <div className="text-xs text-slate-400">الأصول داخل النطاق</div>
          <div className="text-2xl font-bold text-white font-mono tabular-nums">
            {stats.inScope}
            <span className="text-sm font-normal text-slate-500 mr-1.5">
              / {assets.length}
            </span>
          </div>
        </div>
        <div className="p-4 sm:p-5 space-y-1">
          <div className="text-xs text-slate-400">بانتظار موافقة بشرية</div>
          <div className="text-2xl font-bold text-amber-300 font-mono tabular-nums">
            {stats.pending}
          </div>
        </div>
        <div className="p-4 sm:p-5 space-y-1">
          <div className="text-xs text-slate-400">مهام معتمدة أو مكتملة</div>
          <div className="text-2xl font-bold text-emerald-300 font-mono tabular-nums">
            {stats.approved}
          </div>
        </div>
        <div className="p-4 sm:p-5 space-y-1">
          <div className="text-xs text-slate-400">محظورة بقواعد النطاق</div>
          <div className="text-2xl font-bold text-red-300 font-mono tabular-nums">
            {stats.blocked}
          </div>
        </div>
      </section>

      {/* Live Guardrail Brakes & Evidence Anchors Bar */}
      <section className="rounded-lg border border-[#1f2b3c] bg-[#070b11] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[11px]">
        <div className="flex flex-wrap items-center gap-4 text-slate-300">
          <span>
            الأدوار:{" "}
            <strong className="font-mono text-cyan-300" dir="ltr">
              {explorations.length}/{policy.maxTurns}
            </strong>
          </span>
          <span>
            ميزانية الرموز:{" "}
            <strong className="font-mono text-amber-300" dir="ltr">
              {policy.tokenBudget.toLocaleString()}
            </strong>
          </span>
          <span>
            أدلة HTTP المرتبطة:{" "}
            <strong className="font-mono text-emerald-300" dir="ltr">
              {evidencesCount}
            </strong>
          </span>
          <span>
            تأطير الحقن:{" "}
            <strong className={policy.promptInjectionGuard ? "text-emerald-400" : "text-red-400"}>
              {policy.promptInjectionGuard ? "مفعّل" : "معطّل"}
            </strong>
          </span>
        </div>
        {onOpenBrakes && (
          <button
            type="button"
            onClick={onOpenBrakes}
            className="text-cyan-300 hover:text-white font-semibold underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            إدارة المكابح واستيراد HAR
          </button>
        )}
      </section>

      {/* Action Bar */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <h1 className="text-lg font-bold text-white">
            {policy.engagementName}
          </h1>
          <p className="text-xs text-slate-400 leading-relaxed">
            {policy.objective}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setShowAddAsset((v) => !v)}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-sky-400" />
            <span>إضافة أصل</span>
          </button>

          <button
            type="button"
            onClick={handleGeneratePlan}
            disabled={planLoading || assets.length === 0}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            {planLoading ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            <span>
              {planLoading
                ? "جاري التخطيط الذكي..."
                : "توليد خطة بالمخطّط الذكي"}
            </span>
          </button>
        </div>
      </section>

      {planError && (
        <div className="px-4 py-3 rounded-lg border border-red-500/40 bg-red-950/40 text-red-200 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{planError}</span>
        </div>
      )}

      {lastPlanSummary && (
        <div className="px-4 py-3 rounded-lg border border-sky-500/30 bg-sky-950/30 text-sky-100 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
            <span className="leading-relaxed">{lastPlanSummary}</span>
          </div>
          <button
            type="button"
            onClick={onGoToApprovals}
            className="text-sky-300 hover:text-white font-medium whitespace-nowrap shrink-0 cursor-pointer underline underline-offset-4"
          >
            مراجعة في بوابات الموافقة
          </button>
        </div>
      )}

      {/* Optional Add Asset Panel */}
      {showAddAsset && (
        <form
          onSubmit={handleCreateAsset}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-end"
        >
          <div className="md:col-span-2 space-y-1.5">
            <label className="block text-xs text-slate-400">نوع الأصل</label>
            <select
              value={newAssetType}
              onChange={(e) => setNewAssetType(e.target.value as AssetType)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 text-xs focus:outline-none focus:border-sky-500"
            >
              {(Object.keys(ASSET_TYPE_LABELS) as AssetType[]).map((t) => (
                <option key={t} value={t}>
                  {ASSET_TYPE_LABELS[t]}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3 space-y-1.5">
            <label className="block text-xs text-slate-400">
              قيمة الأصل (نطاق / IP / مسار)
            </label>
            <input
              type="text"
              dir="ltr"
              required
              value={newAssetValue}
              onChange={(e) => setNewAssetValue(e.target.value)}
              placeholder="admin.lab.internal"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono text-xs focus:outline-none focus:border-sky-500"
            />
          </div>
          <div className="md:col-span-3 space-y-1.5">
            <label className="block text-xs text-slate-400">مرتبط بـ</label>
            <select
              value={newAssetParent}
              onChange={(e) => setNewAssetParent(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono text-xs focus:outline-none focus:border-sky-500"
            >
              <option value="">(أصل جذري)</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.value}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-2 space-y-1.5">
            <label className="block text-xs text-slate-400">ملاحظة</label>
            <input
              type="text"
              value={newAssetMeta}
              onChange={(e) => setNewAssetMeta(e.target.value)}
              placeholder="وصف مختصر"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 text-xs focus:outline-none focus:border-sky-500"
            />
          </div>
          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold cursor-pointer"
            >
              حفظ الأصل
            </button>
            <button
              type="button"
              onClick={() => setShowAddAsset(false)}
              className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 hover:text-white text-xs cursor-pointer"
            >
              إلغاء
            </button>
          </div>
        </form>
      )}

      {/* Dual-Graph Interactive Split */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* SVG Dual-Graph Canvas */}
        <div className="xl:col-span-8 rounded-xl border border-slate-800 bg-[#070B14] overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-900/60">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <GitBranch className="w-4 h-4 text-sky-400 shrink-0" />
              <span className="font-medium">
                الخريطة المزدوجة (Asset Graph ↔ Exploration Graph)
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(1))))}
                className="p-1.5 rounded border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800 cursor-pointer"
                aria-label="تصغير الخريطة"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums w-10 text-center">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.4, Number((z + 0.1).toFixed(1))))}
                className="p-1.5 rounded border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800 cursor-pointer"
                aria-label="تكبير الخريطة"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="p-1.5 rounded border border-slate-800 text-slate-300 hover:text-white hover:bg-slate-800 cursor-pointer"
                aria-label="إعادة ضبط العرض"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="overflow-auto p-3 max-h-[600px]">
            <div
              dir="ltr"
              style={{
                transform: `scale(${zoom})`,
                transformOrigin: "top center",
              }}
              className="transition-transform duration-150"
            >
              <svg
                viewBox={`0 0 ${layout.svgWidth} ${layout.svgHeight}`}
                className="w-full min-w-[720px] h-auto"
              >
                <defs>
                  <pattern
                    id="grid-dots"
                    width="24"
                    height="24"
                    patternUnits="userSpaceOnUse"
                  >
                    <circle cx="1.5" cy="1.5" r="1" fill="#1E293B" />
                  </pattern>
                </defs>

                <rect
                  width={layout.svgWidth}
                  height={layout.svgHeight}
                  fill="url(#grid-dots)"
                />

                {/* Column Titles */}
                <text
                  x={40 + layout.cardW / 2}
                  y="36"
                  textAnchor="middle"
                  fill="#94A3B8"
                  fontSize="13"
                  fontWeight="600"
                >
                  Exploration Graph (المهام والفرضيات)
                </text>
                <text
                  x={520 + layout.cardW / 2}
                  y="36"
                  textAnchor="middle"
                  fill="#94A3B8"
                  fontSize="13"
                  fontWeight="600"
                >
                  Asset Graph (الأصول والنطاق)
                </text>

                {/* Anchor links: Exploration <-> Asset */}
                {explorations.map((exp) => {
                  const from = layout.expPositions.get(exp.id);
                  const to = layout.assetPositions.get(exp.anchorAssetId);
                  if (!from || !to) return null;
                  const x1 = from.x + layout.cardW;
                  const y1 = from.y + layout.cardH / 2;
                  const x2 = to.x;
                  const y2 = to.y + layout.cardH / 2;
                  const isHighlighted =
                    (selectedKind === "exploration" && selectedId === exp.id) ||
                    (selectedKind === "asset" && selectedId === exp.anchorAssetId);
                  const color = STATUS_STROKE[exp.status];

                  return (
                    <path
                      key={`anchor-${exp.id}`}
                      d={`M ${x1} ${y1} C ${x1 + 95} ${y1}, ${x2 - 95} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={color}
                      strokeWidth={isHighlighted ? 2.4 : 1.4}
                      strokeDasharray="6 4"
                      opacity={isHighlighted ? 1 : 0.45}
                    />
                  );
                })}

                {/* Parent-Child Asset Edges */}
                {assets.map((asset) => {
                  if (!asset.parentId) return null;
                  const parent = layout.assetPositions.get(asset.parentId);
                  const child = layout.assetPositions.get(asset.id);
                  if (!parent || !child) return null;
                  const px = parent.x + layout.cardW + 14;
                  const py = parent.y + layout.cardH / 2;
                  const cx = child.x + layout.cardW;
                  const cy = child.y + layout.cardH / 2;
                  return (
                    <path
                      key={`edge-${asset.id}`}
                      d={`M ${parent.x + layout.cardW} ${py} L ${px} ${py} L ${px} ${cy} L ${cx} ${cy}`}
                      fill="none"
                      stroke="#334155"
                      strokeWidth="1.2"
                    />
                  );
                })}

                {/* Exploration Nodes */}
                {explorations.map((exp) => {
                  const pos = layout.expPositions.get(exp.id);
                  if (!pos) return null;
                  const active =
                    selectedKind === "exploration" && selectedId === exp.id;
                  const strokeColor = active
                    ? "#38BDF8"
                    : STATUS_STROKE[exp.status];
                  const truncatedTitle =
                    exp.title.length > 34
                      ? `${exp.title.slice(0, 34)}...`
                      : exp.title;

                  return (
                    <g
                      key={exp.id}
                      onClick={() => {
                        setSelectedKind("exploration");
                        setSelectedId(exp.id);
                      }}
                      className="cursor-pointer"
                    >
                      <rect
                        x={pos.x}
                        y={pos.y}
                        width={layout.cardW}
                        height={layout.cardH}
                        rx="8"
                        fill={active ? "#0F1E33" : "#0F172A"}
                        stroke={strokeColor}
                        strokeWidth={active ? 2 : 1.2}
                      />
                      <text
                        x={pos.x + 14}
                        y={pos.y + 24}
                        fill="#E2E8F0"
                        fontSize="12"
                        fontWeight="600"
                      >
                        {truncatedTitle}
                      </text>
                      <text
                        x={pos.x + 14}
                        y={pos.y + 46}
                        fill={STATUS_STROKE[exp.status]}
                        fontSize="11"
                      >
                        {STATUS_LABELS[exp.status]} · {RISK_LABELS[exp.riskLevel]}
                      </text>
                    </g>
                  );
                })}

                {/* Asset Nodes */}
                {assets.map((asset) => {
                  const pos = layout.assetPositions.get(asset.id);
                  if (!pos) return null;
                  const active =
                    selectedKind === "asset" && selectedId === asset.id;
                  const strokeColor = active
                    ? "#38BDF8"
                    : asset.inScope
                    ? "#334155"
                    : "#EF4444";

                  return (
                    <g
                      key={asset.id}
                      onClick={() => {
                        setSelectedKind("asset");
                        setSelectedId(asset.id);
                      }}
                      className="cursor-pointer"
                    >
                      <rect
                        x={pos.x}
                        y={pos.y}
                        width={layout.cardW}
                        height={layout.cardH}
                        rx="8"
                        fill={active ? "#0F1E33" : "#0F172A"}
                        stroke={strokeColor}
                        strokeWidth={active ? 2 : 1.2}
                      />
                      <text
                        x={pos.x + 14}
                        y={pos.y + 25}
                        fill="#F8FAFC"
                        fontSize="12.5"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight="600"
                      >
                        {asset.value.length > 30
                          ? `${asset.value.slice(0, 30)}...`
                          : asset.value}
                      </text>
                      <text
                        x={pos.x + 14}
                        y={pos.y + 47}
                        fill={asset.inScope ? "#94A3B8" : "#F87171"}
                        fontSize="11"
                      >
                        {ASSET_TYPE_LABELS[asset.type]} ·{" "}
                        {asset.inScope ? "داخل النطاق" : "خارج / ممنوع"}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>
        </div>

        {/* Node Inspector Panel */}
        <aside className="xl:col-span-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-5">
          {selectedAsset ? (
            <>
              <div className="space-y-1.5 border-b border-slate-800 pb-4">
                <div className="text-xs text-slate-400">
                  تفاصيل الأصل · {ASSET_TYPE_LABELS[selectedAsset.type]}
                </div>
                <h2
                  dir="ltr"
                  className="text-base font-bold text-white font-mono break-all text-right"
                >
                  {selectedAsset.value}
                </h2>
                <div
                  className={`text-xs font-medium ${
                    selectedAsset.inScope ? "text-emerald-300" : "text-red-300"
                  }`}
                >
                  {selectedAsset.inScope
                    ? "مصرح به ضمن قواعد النطاق"
                    : "محظور / خارج النطاق المسموح"}
                </div>
              </div>

              <p className="text-sm text-slate-300 leading-relaxed">
                {selectedAsset.metadata}
              </p>

              <div className="space-y-2.5 pt-2 border-t border-slate-800">
                <div className="text-xs font-medium text-slate-400">
                  مهام الاستكشاف المرتبطة بهذا الأصل
                </div>
                {explorations.filter((e) => e.anchorAssetId === selectedAsset.id)
                  .length === 0 ? (
                  <p className="text-xs text-slate-500">
                    لا توجد مهام مرتبطة حالياً. اضغط «توليد خطة بالمخطّط الذكي»
                    لإضافة مهام مقترحة.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {explorations
                      .filter((e) => e.anchorAssetId === selectedAsset.id)
                      .map((e) => (
                        <button
                          key={e.id}
                          type="button"
                          onClick={() => {
                            setSelectedKind("exploration");
                            setSelectedId(e.id);
                          }}
                          className="w-full text-right p-3 rounded-lg border border-slate-800 bg-slate-950/70 hover:border-slate-700 transition-colors cursor-pointer"
                        >
                          <div className="text-xs font-medium text-slate-100">
                            {e.title}
                          </div>
                          <div
                            className={`text-[11px] mt-1 ${STATUS_TEXT_CLASS[e.status]}`}
                          >
                            {STATUS_LABELS[e.status]} · {RISK_LABELS[e.riskLevel]}
                          </div>
                        </button>
                      ))}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => onInspectEvidenceForAsset(selectedAsset.id)}
                  className="flex-1 px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold cursor-pointer whitespace-nowrap"
                >
                  تحليل دليل HTTP لهذا الأصل
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onDeleteAsset(selectedAsset.id);
                    const next = assets.find((a) => a.id !== selectedAsset.id);
                    if (next) setSelectedId(next.id);
                  }}
                  className="p-2 rounded-lg border border-slate-700 text-slate-400 hover:text-red-300 hover:border-red-500/40 cursor-pointer"
                  aria-label="حذف الأصل"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </>
          ) : selectedExp ? (
            <>
              <div className="space-y-1.5 border-b border-slate-800 pb-4">
                <div className="text-xs text-slate-400">
                  مهمة استكشاف · {selectedExp.modelTier === "planner" ? "المخطّط الذكي" : "يدوي"}
                </div>
                <h2 className="text-base font-bold text-white leading-snug">
                  {selectedExp.title}
                </h2>
                <div
                  className={`text-xs font-medium ${STATUS_TEXT_CLASS[selectedExp.status]}`}
                >
                  {STATUS_LABELS[selectedExp.status]} · خطورة:{" "}
                  {RISK_LABELS[selectedExp.riskLevel]}
                </div>
              </div>

              <p className="text-sm text-slate-300 leading-relaxed">
                {selectedExp.rationale}
              </p>

              <div className="space-y-1.5">
                <div className="text-xs text-slate-400">
                  تقييم بوابة النطاق والحماية
                </div>
                <div className="text-xs text-slate-200 p-3 rounded-lg border border-slate-800 bg-slate-950/70 leading-relaxed">
                  {selectedExp.guardrailReason}
                </div>
              </div>

              {selectedExp.suggestedCheck && (
                <div className="space-y-1.5">
                  <div className="text-xs text-slate-400">
                    فحص القراءة / التدقيق المقترح
                  </div>
                  <CodeBlock code={selectedExp.suggestedCheck} compact />
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-slate-800">
                {selectedExp.status !== "blocked" && (
                  <>
                    <button
                      type="button"
                      onClick={() =>
                        onUpdateExplorationStatus(
                          selectedExp.id,
                          "approved",
                          "تمت الموافقة البشرية من لوحة الخريطة المزدوجة"
                        )
                      }
                      className="flex-1 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer whitespace-nowrap"
                    >
                      موافقة
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onUpdateExplorationStatus(
                          selectedExp.id,
                          "rejected",
                          "تم الرفض يدوياً بواسطة المشغّل"
                        )
                      }
                      className="flex-1 px-3 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium cursor-pointer whitespace-nowrap"
                    >
                      رفض
                    </button>
                  </>
                )}
                <button
                  type="button"
                  onClick={() =>
                    onInspectEvidenceForAsset(
                      selectedExp.anchorAssetId,
                      selectedExp.id
                    )
                  }
                  className="w-full px-3 py-2 rounded-lg bg-sky-500/15 border border-sky-500/40 hover:bg-sky-500/25 text-sky-200 text-xs font-medium cursor-pointer"
                >
                  إرفاق وتحليل دليل HTTP لهذه المهمة
                </button>
              </div>
            </>
          ) : (
            <div className="py-12 text-center text-sm text-slate-400">
              اختر أي عقدة من الخريطة المزدوجة لعرض تفاصيلها والتحكم فيها.
            </div>
          )}
        </aside>
      </section>
    </div>
  );
}
