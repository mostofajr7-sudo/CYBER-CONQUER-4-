import { useEffect, useState } from "react";
import {
  AlertCircle,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  SEVERITY_LABELS,
  type AssetNode,
  type EvidenceSeverity,
  type ExplorationNode,
  type HeaderAuditItem,
  type HttpEvidence,
} from "../types/artex";
import { CodeBlock } from "./CodeBlock";

interface EvidenceAnalyzerViewProps {
  assets: AssetNode[];
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  enablePromptGuard: boolean;
  preselectedAssetId: string | null;
  preselectedExplorationId: string | null;
  onConsumePreselection: () => void;
  onAddEvidence: (evidence: HttpEvidence) => void;
  onDeleteEvidence: (id: string) => void;
}

const SEVERITY_TEXT: Record<EvidenceSeverity, string> = {
  info: "text-slate-300",
  low: "text-sky-300",
  medium: "text-amber-300",
  high: "text-orange-300",
  critical: "text-red-300",
};

const HEADER_STATUS_LABEL: Record<HeaderAuditItem["status"], string> = {
  present: "موجود وسليم",
  weak: "إعداد ضعيف",
  missing: "مفقود",
};

const HEADER_STATUS_COLOR: Record<HeaderAuditItem["status"], string> = {
  present: "text-emerald-300",
  weak: "text-amber-300",
  missing: "text-red-300",
};

const SAMPLE_REQ = `GET /v1/auth/session HTTP/1.1
Host: api.lab.internal
User-Agent: Authorized-Lab-Auditor/1.0
Origin: https://portal.lab.internal
Accept: application/json`;

const SAMPLE_RES = `HTTP/1.1 200 OK
Server: nginx/1.20.1
Content-Type: application/json
Access-Control-Allow-Origin: https://portal.lab.internal
Access-Control-Allow-Credentials: true
Set-Cookie: auth_sid=sample_token_only; Path=/
X-Powered-By: Express

{"authenticated": true, "role": "viewer"}`;

export function EvidenceAnalyzerView({
  assets,
  explorations,
  evidences,
  enablePromptGuard,
  preselectedAssetId,
  preselectedExplorationId,
  onConsumePreselection,
  onAddEvidence,
  onDeleteEvidence,
}: EvidenceAnalyzerViewProps) {
  const [title, setTitle] = useState("");
  const [assetId, setAssetId] = useState(assets[0]?.id ?? "");
  const [explorationId, setExplorationId] = useState<string>("");
  const [rawRequest, setRawRequest] = useState("");
  const [rawResponse, setRawResponse] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>(
    evidences[0]?.id ?? ""
  );

  useEffect(() => {
    if (preselectedAssetId) {
      setAssetId(preselectedAssetId);
      setExplorationId(preselectedExplorationId ?? "");
      onConsumePreselection();
    }
  }, [preselectedAssetId, preselectedExplorationId]);

  const activeEvidence =
    evidences.find((e) => e.id === selectedEvidenceId) ?? evidences[0] ?? null;

  const handleLoadSample = () => {
    setTitle("تدقيق رؤوس جلسة API في api.lab.internal");
    setRawRequest(SAMPLE_REQ);
    setRawResponse(SAMPLE_RES);
    const apiAsset = assets.find((a) => a.value.includes("api."));
    if (apiAsset) setAssetId(apiAsset.id);
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if ((!rawRequest.trim() && !rawResponse.trim()) || loading) return;

    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/artex/analyze-http", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: title.trim() || "لقطة HTTP للمراجعة الدفاعية",
          rawRequest,
          rawResponse,
          enablePromptGuard,
        }),
      });

      const data = (await res.json()) as {
        error?: string;
        summary?: string;
        severity?: string;
        findings?: string[];
        headersAudit?: HeaderAuditItem[];
        remediation?: string[];
        injectionWarning?: string;
        modelUsed?: string;
      };

      if (!res.ok) {
        throw new Error(data.error ?? "فشل تحليل دليل HTTP.");
      }

      const validSeverities: EvidenceSeverity[] = [
        "info",
        "low",
        "medium",
        "high",
        "critical",
      ];
      const severity: EvidenceSeverity = validSeverities.includes(
        data.severity as EvidenceSeverity
      )
        ? (data.severity as EvidenceSeverity)
        : "info";

      const newEv: HttpEvidence = {
        id: `ev-${Date.now()}`,
        assetId: assetId || assets[0]?.id || "",
        explorationNodeId: explorationId || null,
        title: title.trim() || "لقطة HTTP محللة",
        rawRequest,
        rawResponse,
        analysisSummary: data.summary ?? "تم التحليل بدون ملخص إضافي.",
        severity,
        findings: Array.isArray(data.findings) ? data.findings : [],
        headersAudit: Array.isArray(data.headersAudit) ? data.headersAudit : [],
        remediation: Array.isArray(data.remediation) ? data.remediation : [],
        injectionWarning:
          data.injectionWarning ??
          "لا توجد مؤشرات لمحاولة حقن تعليمات داخل الاستجابة.",
        analyzedByModel: data.modelUsed ?? "gemini-4-hydrogen (worker)",
        createdAt: new Date().toISOString(),
      };

      onAddEvidence(newEv);
      setSelectedEvidenceId(newEv.id);
      setTitle("");
      setRawRequest("");
      setRawResponse("");
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "حدث خطأ غير متوقع أثناء التحليل."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Capture & Analyze Form */}
      <form
        onSubmit={handleAnalyze}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 sm:p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="space-y-1">
            <h1 className="text-lg font-bold text-white">
              محلل الأدلة وطلبات HTTP (نموذج العامل السريع)
            </h1>
            <p className="text-xs text-slate-400">
              {enablePromptGuard
                ? "عزل الحماية ضد حقن الأوامر مفعّل (<untrusted_http_evidence>)"
                : "وضع التحليل المباشر مفعّل"}
              {" · "}يتم ربط الدليل مباشرة بالأصل ومهمة الاستكشاف.
            </p>
          </div>
          <button
            type="button"
            onClick={handleLoadSample}
            className="px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-100 text-xs font-medium cursor-pointer whitespace-nowrap shrink-0"
          >
            تحميل مثال مختبري
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">عنوان الدليل</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="مثال: فحص رؤوس بوابة الدخول"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              الأصل المرتبط (Asset)
            </label>
            <select
              value={assetId}
              onChange={(e) => setAssetId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-500"
            >
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.value}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              مهمة الاستكشاف (اختياري)
            </label>
            <select
              value={explorationId}
              onChange={(e) => setExplorationId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value="">(بدون ربط بمهمة محددة)</option>
              {explorations.map((exp) => (
                <option key={exp.id} value={exp.id}>
                  {exp.title}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              طلب HTTP الخام (Raw Request)
            </label>
            <textarea
              dir="ltr"
              rows={6}
              value={rawRequest}
              onChange={(e) => setRawRequest(e.target.value)}
              placeholder={"GET /login HTTP/1.1\nHost: portal.lab.internal\n..."}
              className="w-full px-3.5 py-2.5 rounded-lg bg-[#070B14] border border-slate-800 text-[13px] font-mono text-slate-200 focus:outline-none focus:border-sky-500 resize-y"
            />
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-slate-400">
              استجابة HTTP الخام (Raw Response)
            </label>
            <textarea
              dir="ltr"
              rows={6}
              value={rawResponse}
              onChange={(e) => setRawResponse(e.target.value)}
              placeholder={"HTTP/1.1 200 OK\nServer: nginx\n..."}
              className="w-full px-3.5 py-2.5 rounded-lg bg-[#070B14] border border-slate-800 text-[13px] font-mono text-slate-200 focus:outline-none focus:border-sky-500 resize-y"
            />
          </div>
        </div>

        {error && (
          <div className="px-4 py-3 rounded-lg border border-red-500/40 bg-red-950/40 text-red-200 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex items-center justify-between gap-4">
          <span className="text-xs text-slate-500">
            يُعزل المحتوى الخام كبيانات غير موثوقة قبل إرساله للتحليل.
          </span>
          <button
            type="submit"
            disabled={loading || (!rawRequest.trim() && !rawResponse.trim())}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 text-xs font-semibold cursor-pointer whitespace-nowrap"
          >
            {loading ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Sparkles className="w-4 h-4" />
            )}
            <span>{loading ? "جاري التحليل..." : "تحليل الدليل وحفظه"}</span>
          </button>
        </div>
      </form>

      {/* Saved Evidence Store */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <aside className="xl:col-span-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
            <h2 className="text-sm font-semibold text-white">
              سجل الأدلة المحفوظة
            </h2>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {evidences.length}
            </span>
          </div>

          {evidences.length === 0 ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              لا توجد أدلة محللة بعد. استخدم النموذج أعلاه لتحليل أول لقطة HTTP.
            </p>
          ) : (
            <div className="space-y-2">
              {evidences.map((ev) => {
                const asset = assets.find((a) => a.id === ev.assetId);
                const active = activeEvidence?.id === ev.id;
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setSelectedEvidenceId(ev.id)}
                    className={`w-full text-right p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      active
                        ? "bg-slate-800 border-sky-500/60"
                        : "bg-slate-950/70 border-slate-800 hover:border-slate-700"
                    }`}
                  >
                    <div className="text-xs font-semibold text-white leading-snug">
                      {ev.title}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] mt-1.5 text-slate-400">
                      <span className={SEVERITY_TEXT[ev.severity]}>
                        {SEVERITY_LABELS[ev.severity]}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span dir="ltr" className="font-mono text-slate-300">
                        {asset?.value ?? "—"}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        <div className="xl:col-span-8 rounded-xl border border-slate-800 bg-slate-900/50 p-5 sm:p-6 space-y-5">
          {!activeEvidence ? (
            <div className="py-16 text-center text-sm text-slate-400">
              اختر دليلاً من القائمة الجانبية لعرض التدقيق التفصيلي.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`font-semibold ${SEVERITY_TEXT[activeEvidence.severity]}`}
                    >
                      درجة الخطورة: {SEVERITY_LABELS[activeEvidence.severity]}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span dir="ltr" className="font-mono text-slate-400">
                      {activeEvidence.analyzedByModel}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-white">
                    {activeEvidence.title}
                  </h2>
                </div>

                <button
                  type="button"
                  onClick={() => onDeleteEvidence(activeEvidence.id)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 text-slate-400 hover:text-red-300 hover:border-red-500/40 text-xs cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>حذف</span>
                </button>
              </div>

              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-white">
                  ملخص التحليل الدفاعي
                </h3>
                <p className="text-sm text-slate-200 leading-relaxed">
                  {activeEvidence.analysisSummary}
                </p>
              </div>

              {/* Prompt-injection check note */}
              <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-950/80 text-xs flex items-start gap-2.5 text-slate-300">
                {activeEvidence.injectionWarning.includes("لا توجد") ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                )}
                <span>
                  <strong className="text-white ml-1">فحص حقن الأوامر:</strong>
                  {activeEvidence.injectionWarning}
                </span>
              </div>

              {activeEvidence.headersAudit.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-sm font-semibold text-white">
                    تدقيق رؤوس الأمان (Security Headers)
                  </h3>
                  <div className="overflow-x-auto rounded-lg border border-slate-800">
                    <table className="w-full text-xs text-right border-collapse">
                      <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="px-3.5 py-2.5 font-medium">الرأس</th>
                          <th className="px-3.5 py-2.5 font-medium">الحالة</th>
                          <th className="px-3.5 py-2.5 font-medium">الملاحظة</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/80">
                        {activeEvidence.headersAudit.map((row, i) => (
                          <tr key={i} className="hover:bg-slate-900/50">
                            <td
                              dir="ltr"
                              className="px-3.5 py-2.5 font-mono text-slate-200 text-left whitespace-nowrap"
                            >
                              {row.header}
                            </td>
                            <td
                              className={`px-3.5 py-2.5 whitespace-nowrap font-medium ${HEADER_STATUS_COLOR[row.status]}`}
                            >
                              {HEADER_STATUS_LABEL[row.status]}
                            </td>
                            <td className="px-3.5 py-2.5 text-slate-300">
                              {row.note}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <h3 className="text-sm font-semibold text-white">
                    الملاحظات المكتشفة
                  </h3>
                  <ul className="list-disc list-inside space-y-1.5 text-xs text-slate-300 leading-relaxed">
                    {activeEvidence.findings.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-2">
                  <h3 className="text-sm font-semibold text-white">
                    خطوات المعالجة الدفاعية
                  </h3>
                  <ul className="list-disc list-inside space-y-1.5 text-xs text-emerald-200/90 leading-relaxed">
                    {activeEvidence.remediation.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {(activeEvidence.rawRequest || activeEvidence.rawResponse) && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-800">
                  {activeEvidence.rawRequest && (
                    <div className="space-y-1.5">
                      <div className="text-xs text-slate-400">
                        الطلب الخام المحفوظ
                      </div>
                      <CodeBlock
                        code={activeEvidence.rawRequest}
                        label="HTTP Request"
                        compact
                      />
                    </div>
                  )}
                  {activeEvidence.rawResponse && (
                    <div className="space-y-1.5">
                      <div className="text-xs text-slate-400">
                        الاستجابة الخام المحفوظة
                      </div>
                      <CodeBlock
                        code={activeEvidence.rawResponse}
                        label="HTTP Response"
                        compact
                      />
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
