import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Loader2,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import type {
  AuditLogEntry,
  ThreatAnalysisRecord,
} from "../types/conquer";
import { extractIocs } from "../utils/securityGuards";

interface ThreatLabViewProps {
  threats: ThreatAnalysisRecord[];
  onAddThreat: (record: ThreatAnalysisRecord) => void;
  onDeleteThreat: (id: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

const SAMPLE_THREAT_DATA = `Alert: Repeated SSH authentication failures followed by blocked DB probe
Source IP: 203.0.113.45 targeting 192.168.10.10 and 192.168.10.20:5432
Observed callback reference: https://suspicious-check.example.com/beacon
Sample SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`;

export function ThreatLabView({
  threats,
  onAddThreat,
  onDeleteThreat,
  onLogAudit,
}: ThreatLabViewProps) {
  const [title, setTitle] = useState("تحليل محاولات مصادقة SSH وفحص قاعدة بيانات");
  const [sourceType, setSourceType] =
    useState<ThreatAnalysisRecord["sourceType"]>("logs");
  const [rawInput, setRawInput] = useState(SAMPLE_THREAT_DATA);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>(threats[0]?.id ?? "");

  const liveIocs = useMemo(() => extractIocs(rawInput), [rawInput]);
  const activeThreat =
    threats.find((t) => t.id === selectedId) ?? threats[0] ?? null;

  const handleAnalyzeThreat = async () => {
    if (!rawInput.trim() || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/conquer/threat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title,
          sourceType,
          rawInput,
          iocs: liveIocs,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        summary?: string;
        severity?: ThreatAnalysisRecord["severity"];
        confidence?: ThreatAnalysisRecord["confidence"];
        classification?: string;
        mitreMappings?: ThreatAnalysisRecord["mitreMappings"];
        recommendations?: string[];
        modelUsed?: string;
      };
      if (!res.ok) throw new Error(data.error ?? "تعذر تحليل التهديد.");

      const record: ThreatAnalysisRecord = {
        id: `thr-${Date.now()}`,
        title: title.trim() || "تحليل تهديد",
        sourceType,
        rawInput,
        summary: data.summary ?? "",
        severity: data.severity ?? "medium",
        confidence: data.confidence ?? "medium",
        classification: data.classification ?? "سلوك يتطلب مراجعة",
        iocs: liveIocs,
        mitreMappings: Array.isArray(data.mitreMappings)
          ? data.mitreMappings
          : [],
        recommendations: Array.isArray(data.recommendations)
          ? data.recommendations
          : [],
        modelUsed: data.modelUsed ?? "gemini-4-hydrogen",
        createdAt: new Date().toISOString(),
      };
      onAddThreat(record);
      setSelectedId(record.id);
      onLogAudit({
        actor: "worker",
        action: "threat_analysis",
        decision: "info",
        target: `${record.iocs.length} IOCs`,
        detail: `${record.classification} · ${record.severity}`,
        source: "ThreatLabView",
      });
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "خطأ أثناء تحليل بيانات التهديد."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-red-500" />
          <h2 className="text-sm font-semibold text-white">
            مركز التهديدات واستخراج IOCs (دفاعي)
          </h2>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="sm:col-span-2 rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
            placeholder="عنوان الحدث"
          />
          <select
            value={sourceType}
            onChange={(e) =>
              setSourceType(e.target.value as ThreatAnalysisRecord["sourceType"])
            }
            className="rounded-lg border border-[#232834] bg-[#050608] px-2.5 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
          >
            <option value="logs">سجلات Logs</option>
            <option value="behavior">سلوك مشبوه</option>
            <option value="malware_static">ملخص ساكن</option>
            <option value="alert">تنبيه أمني</option>
          </select>
        </div>

        <textarea
          dir="ltr"
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          rows={9}
          className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 font-mono text-[11px] text-slate-200 leading-relaxed focus:outline-none focus:border-red-500/60"
        />

        <div className="rounded-lg border border-[#232834] bg-[#050608] p-3 space-y-1.5">
          <div className="text-[11px] text-slate-400">
            مؤشرات IOCs المستخرجة حتمياً ({liveIocs.length})
          </div>
          {liveIocs.length === 0 ? (
            <div className="text-[11px] text-slate-500">لا توجد مؤشرات بعد.</div>
          ) : (
            <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] font-mono text-slate-300" dir="ltr">
              {liveIocs.slice(0, 10).map((i) => (
                <span key={`${i.type}-${i.value}`}>
                  <span className="text-red-400">{i.type}:</span>
                  {i.value.length > 22 ? `${i.value.slice(0, 18)}…` : i.value}
                </span>
              ))}
            </div>
          )}
        </div>

        {error && (
          <div className="text-xs text-red-400 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="button"
          onClick={handleAnalyzeThreat}
          disabled={loading}
          className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer"
        >
          {loading ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <Sparkles className="w-3.5 h-3.5" />
          )}
          <span>{loading ? "جاري التحليل..." : "تحليل وربط MITRE ATT&CK"}</span>
        </button>

        {threats.length > 0 && (
          <div className="pt-3 border-t border-[#232834] space-y-2">
            {threats.map((t) => (
              <div
                key={t.id}
                className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-xs ${
                  activeThreat?.id === t.id
                    ? "bg-red-950/20 border-red-500/40 text-white"
                    : "bg-[#050608] border-[#232834] text-slate-300"
                }`}
              >
                <button
                  type="button"
                  onClick={() => setSelectedId(t.id)}
                  className="flex-1 text-right truncate cursor-pointer"
                >
                  {t.title}
                </button>
                <button
                  type="button"
                  onClick={() => onDeleteThreat(t.id)}
                  className="text-slate-500 hover:text-red-400 cursor-pointer"
                  aria-label="حذف"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
        {!activeThreat ? (
          <div className="py-20 text-center text-xs text-slate-500">
            أرسل تنبيهاً أو سلوكاً لعرض تصنيف المخاطر وربط MITRE وتوصيات الاحتواء.
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#232834] pb-3">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  {activeThreat.title}
                </h3>
                <div className="text-[11px] text-slate-400 mt-1">
                  التصنيف:{" "}
                  <span className="text-slate-200">
                    {activeThreat.classification}
                  </span>{" "}
                  · الشدة:{" "}
                  <span className="font-mono text-red-400">
                    {activeThreat.severity.toUpperCase()}
                  </span>{" "}
                  · الثقة:{" "}
                  <span className="font-mono text-slate-200">
                    {activeThreat.confidence}
                  </span>
                </div>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              {activeThreat.summary}
            </p>

            {activeThreat.mitreMappings.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-white">
                  ربط MITRE ATT&CK
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-[11px] text-right border-collapse">
                    <thead>
                      <tr className="border-b border-[#232834] text-slate-500">
                        <th className="py-2 px-2">المعرّف</th>
                        <th className="py-2 px-2">التكتيك / التقنية</th>
                        <th className="py-2 px-2">مبرر الربط</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeThreat.mitreMappings.map((m, idx) => (
                        <tr
                          key={`${activeThreat.id}-m-${idx}`}
                          className="border-b border-[#232834]/50"
                        >
                          <td className="py-2 px-2 font-mono text-red-400" dir="ltr">
                            {m.id}
                          </td>
                          <td className="py-2 px-2 text-slate-200">
                            {m.tactic} · {m.name}
                          </td>
                          <td className="py-2 px-2 text-slate-400">
                            {m.reason}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {activeThreat.recommendations.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-white">
                  توصيات الاحتواء الدفاعية
                </h4>
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc pr-4">
                  {activeThreat.recommendations.map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}
