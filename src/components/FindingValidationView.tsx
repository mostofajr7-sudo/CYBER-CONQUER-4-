import { useMemo, useState } from "react";
import {
  CheckCircle2,
  ClipboardCheck,
  Loader2,
  Plus,
  Sparkles,
  Trash2,
} from "lucide-react";
import type { HttpEvidence } from "../types/artex";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  NmapHostRecord,
} from "../types/conquer";
import type {
  FindingValidationStatus,
  ValidatedFinding,
} from "../types/expansion";
import { calculatePriorityScore } from "../utils/cryptoVault";

interface FindingValidationViewProps {
  emergencyStop: boolean;
  findings: ValidatedFinding[];
  nmapHosts: NmapHostRecord[];
  evidences: HttpEvidence[];
  codeReviews: CodeReviewRecord[];
  onAddFinding: (f: ValidatedFinding) => void;
  onUpdateFinding: (id: string, patch: Partial<ValidatedFinding>) => void;
  onDeleteFinding: (id: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

const STATUS_LABELS: Record<FindingValidationStatus, string> = {
  pending: "بانتظار التحقق",
  confirmed: "مؤكد بدليل",
  false_positive: "إيجابية كاذبة",
  mitigated: "تمت المعالجة",
  retest_passed: "نجح إعادة الاختبار",
};

export function FindingValidationView({
  emergencyStop,
  findings,
  nmapHosts,
  evidences,
  codeReviews,
  onAddFinding,
  onUpdateFinding,
  onDeleteFinding,
  onLogAudit,
}: FindingValidationViewProps) {
  const [title, setTitle] = useState("");
  const [assetRef, setAssetRef] = useState("192.168.10.20");
  const [severity, setSeverity] =
    useState<ValidatedFinding["severity"]>("medium");
  const [evidenceSummary, setEvidenceSummary] = useState("");
  const [validatingId, setValidatingId] = useState<string | null>(null);
  const [filterStatus, setFilterStatus] = useState<string>("ALL");

  const sortedFindings = useMemo(() => {
    const base =
      filterStatus === "ALL"
        ? findings
        : findings.filter((f) => f.status === filterStatus);
    return [...base].sort((a, b) => b.priorityScore - a.priorityScore);
  }, [findings, filterStatus]);

  const handleAddManual = () => {
    if (!title.trim()) return;
    const score = calculatePriorityScore(
      severity,
      "pending",
      Boolean(evidenceSummary.trim())
    );
    const f: ValidatedFinding = {
      id: `fnd-${Date.now()}`,
      title: title.trim(),
      sourceEngine: "Manual",
      assetRef: assetRef.trim() || "غير محدد",
      severity,
      priorityScore: score,
      status: "pending",
      evidenceSummary: evidenceSummary.trim(),
      falsePositiveReason: "",
      remediationPlan: "",
      retestNote: "",
      aiAssessment: "",
      updatedAt: new Date().toISOString(),
    };
    onAddFinding(f);
    setTitle("");
    setEvidenceSummary("");
    onLogAudit({
      actor: "human",
      action: "add_finding",
      decision: "info",
      target: f.assetRef,
      detail: `${f.title} (أولوية ${score})`,
      source: "FindingValidation",
    });
  };

  const handleImportFromEngines = () => {
    let imported = 0;
    const existingTitles = new Set(findings.map((f) => f.title.toLowerCase()));

    nmapHosts.forEach((h) => {
      h.ports
        .filter((p) => p.riskLevel === "high")
        .forEach((p) => {
          const t = `خدمة عالية الحساسية مكشوفة: ${h.ip}:${p.port} (${p.service})`;
          if (!existingTitles.has(t.toLowerCase())) {
            onAddFinding({
              id: `fnd-nmap-${h.ip}-${p.port}-${Date.now()}-${imported}`,
              title: t,
              sourceEngine: "Nmap",
              assetRef: h.ip,
              severity: "high",
              priorityScore: calculatePriorityScore("high", "pending", true),
              status: "pending",
              evidenceSummary: p.riskNote,
              falsePositiveReason: "",
              remediationPlan: "مراجعة عزل الشبكة (Segmentation) وتقييد الوصول للخدمة.",
              retestNote: "",
              aiAssessment: "",
              updatedAt: new Date().toISOString(),
            });
            imported += 1;
          }
        });
    });

    evidences.forEach((ev) => {
      const t = `دليل HTTP: ${ev.title}`;
      if (!existingTitles.has(t.toLowerCase())) {
        onAddFinding({
          id: `fnd-http-${ev.id}`,
          title: t,
          sourceEngine: "HTTP",
          assetRef: ev.title,
          severity: ev.severity,
          priorityScore: calculatePriorityScore(ev.severity, "pending", true),
          status: "pending",
          evidenceSummary: ev.analysisSummary,
          falsePositiveReason: "",
          remediationPlan: ev.remediation.join(" | "),
          retestNote: "",
          aiAssessment: "",
          updatedAt: new Date().toISOString(),
        });
        imported += 1;
      }
    });

    codeReviews.forEach((cr) => {
      cr.findings.forEach((cf, idx) => {
        const t = `${cr.language} سطر ${cf.line}: ${cf.issue}`;
        if (!existingTitles.has(t.toLowerCase())) {
          onAddFinding({
            id: `fnd-code-${cr.id}-${idx}`,
            title: t,
            sourceEngine: "Code",
            assetRef: cr.title,
            severity: cf.severity,
            priorityScore: calculatePriorityScore(
              cf.severity,
              cf.confidence === "confirmed" ? "confirmed" : "pending",
              true
            ),
            status: cf.confidence === "confirmed" ? "confirmed" : "pending",
            evidenceSummary: cf.impact,
            falsePositiveReason: "",
            remediationPlan: cf.remediation,
            retestNote: "",
            aiAssessment: "",
            updatedAt: new Date().toISOString(),
          });
          imported += 1;
        }
      });
    });

    onLogAudit({
      actor: "system",
      action: "import_findings",
      decision: "info",
      target: `${imported} findings`,
      detail: "سحب النتائج الأولية من Nmap وHTTP ومراجعات الكود.",
      source: "FindingValidation",
    });
  };

  const handleAiFalsePositiveCheck = async (f: ValidatedFinding) => {
    if (emergencyStop || validatingId) return;
    setValidatingId(f.id);
    try {
      const res = await fetch("/api/conquer/validate-finding", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: f.title,
          sourceEngine: f.sourceEngine,
          assetRef: f.assetRef,
          severity: f.severity,
          evidenceSummary: f.evidenceSummary,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        likelyStatus?: FindingValidationStatus;
        falsePositiveRisk?: string;
        rationale?: string;
        remediationPlan?: string;
        retestStep?: string;
      };
      if (!res.ok) throw new Error(data.error ?? "تعذر التقييم.");
      onUpdateFinding(f.id, {
        aiAssessment: `احتمال الإيجابية الكاذبة: ${data.falsePositiveRisk ?? "medium"} · المقترح: ${data.likelyStatus ?? "pending"} — ${data.rationale ?? ""}`,
        remediationPlan: f.remediationPlan || data.remediationPlan || "",
        retestNote: f.retestNote || data.retestStep || "",
        updatedAt: new Date().toISOString(),
      });
    } catch {
      onUpdateFinding(f.id, {
        aiAssessment: "تعذر إكمال التقييم الآلي الآن — تحقق من جاهزية الخادم.",
      });
    } finally {
      setValidatingId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Add + Auto-Pull Toolbar */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#232834] pb-3">
          <div className="flex items-center gap-2">
            <ClipboardCheck className="w-4 h-4 text-red-500" />
            <div>
              <h2 className="text-sm font-semibold text-white">
                التحقق من النتائج وكشف الإيجابيات الكاذبة والمعالجة وإعادة الاختبار
              </h2>
              <p className="text-[11px] text-slate-400">
                ترتيب الأولوية حتمي (1–100) · دورة كاملة من المراجعة حتى اجتياز إعادة الاختبار.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={handleImportFromEngines}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-red-500/40 bg-red-600/15 hover:bg-red-600/25 text-red-200 text-xs font-medium cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>سحب نتائج Nmap وHTTP والكود</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="عنوان النتيجة الأمنية..."
            className="md:col-span-4 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white"
          />
          <input
            dir="ltr"
            value={assetRef}
            onChange={(e) => setAssetRef(e.target.value)}
            placeholder="Asset / IP"
            className="md:col-span-2 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs font-mono text-white"
          />
          <select
            value={severity}
            onChange={(e) =>
              setSeverity(e.target.value as ValidatedFinding["severity"])
            }
            className="md:col-span-2 rounded-lg border border-[#232834] bg-[#050608] px-2.5 py-2 text-xs text-white"
          >
            <option value="critical">حرج (Critical)</option>
            <option value="high">مرتفع (High)</option>
            <option value="medium">متوسط (Medium)</option>
            <option value="low">منخفض (Low)</option>
            <option value="info">معلوماتي (Info)</option>
          </select>
          <input
            value={evidenceSummary}
            onChange={(e) => setEvidenceSummary(e.target.value)}
            placeholder="ملخص الدليل الفعلي..."
            className="md:col-span-3 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white"
          />
          <button
            type="button"
            onClick={handleAddManual}
            className="md:col-span-1 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold cursor-pointer py-2"
          >
            إضافة
          </button>
        </div>
      </section>

      {/* Filters + Lifecycle List */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#232834] pb-3">
          <span className="text-xs font-semibold text-white">
            سجل النتائج حسب الأولوية ({sortedFindings.length})
          </span>
          <div className="flex flex-wrap items-center gap-1 text-[11px]">
            {(
              [
                "ALL",
                "pending",
                "confirmed",
                "false_positive",
                "mitigated",
                "retest_passed",
              ] as const
            ).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setFilterStatus(st)}
                className={`px-2 py-1 rounded cursor-pointer ${
                  filterStatus === st
                    ? "bg-red-600/20 text-red-300 border border-red-500/40"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                {st === "ALL" ? "الكل" : STATUS_LABELS[st]}
              </button>
            ))}
          </div>
        </div>

        {sortedFindings.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-500">
            لا توجد نتائج مسجلة بعد. اضغط «سحب نتائج Nmap وHTTP والكود» أو أضف نتيجة يدوياً.
          </div>
        ) : (
          <div className="space-y-4">
            {sortedFindings.map((f) => (
              <div
                key={f.id}
                className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-white">
                      <span className="font-mono text-red-400 tabular-nums">
                        [{f.priorityScore}]
                      </span>
                      <span>{f.title}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-1" dir="ltr">
                      {f.sourceEngine} · {f.assetRef} · {f.severity.toUpperCase()}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={f.status}
                      onChange={(e) => {
                        const status = e.target.value as FindingValidationStatus;
                        onUpdateFinding(f.id, {
                          status,
                          priorityScore: calculatePriorityScore(
                            f.severity,
                            status,
                            Boolean(f.evidenceSummary)
                          ),
                          updatedAt: new Date().toISOString(),
                        });
                      }}
                      className="rounded border border-[#232834] bg-[#0C0E13] px-2 py-1 text-[11px] text-slate-200"
                    >
                      {Object.entries(STATUS_LABELS).map(([k, lbl]) => (
                        <option key={k} value={k}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => handleAiFalsePositiveCheck(f)}
                      disabled={validatingId === f.id || emergencyStop}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-500/40 bg-red-600/15 hover:bg-red-600/25 disabled:opacity-40 text-[11px] text-red-200 cursor-pointer"
                    >
                      {validatingId === f.id ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Sparkles className="w-3 h-3" />
                      )}
                      <span>فحص الإيجابية الكاذبة</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteFinding(f.id)}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                      aria-label="حذف"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {f.evidenceSummary && (
                  <p className="text-xs text-slate-300 leading-relaxed">
                    الدليل: {f.evidenceSummary}
                  </p>
                )}

                {f.aiAssessment && (
                  <div className="text-[11px] text-amber-300/90 border-t border-[#232834] pt-2 leading-relaxed">
                    {f.aiAssessment}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[#232834]">
                  <label className="space-y-1 text-[11px] text-slate-400">
                    <span>خطة المعالجة (Remediation Planner)</span>
                    <input
                      value={f.remediationPlan}
                      onChange={(e) =>
                        onUpdateFinding(f.id, { remediationPlan: e.target.value })
                      }
                      className="w-full rounded border border-[#232834] bg-[#0C0E13] px-2.5 py-1.5 text-xs text-slate-200"
                    />
                  </label>
                  <label className="space-y-1 text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                      ملاحظة إعادة الاختبار (Retest Manager)
                    </span>
                    <input
                      value={f.retestNote}
                      onChange={(e) =>
                        onUpdateFinding(f.id, { retestNote: e.target.value })
                      }
                      className="w-full rounded border border-[#232834] bg-[#0C0E13] px-2.5 py-1.5 text-xs text-slate-200"
                    />
                  </label>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
