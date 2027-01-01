import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { SAMPLE_SECURITY_LOGS } from "../data/conquerKnowledge";
import type {
  AuditLogEntry,
  CustodyItem,
  NormalizedLogEntry,
} from "../types/conquer";
import { computeSha256Hex, normalizeLogs } from "../utils/securityGuards";

interface ForensicsLogsViewProps {
  custodyItems: CustodyItem[];
  onAddCustody: (item: CustodyItem) => void;
  onUpdateCustodyStatus: (id: string, status: "verified" | "tampered") => void;
  onDeleteCustody: (id: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

export function ForensicsLogsView({
  custodyItems,
  onAddCustody,
  onUpdateCustodyStatus,
  onDeleteCustody,
  onLogAudit,
}: ForensicsLogsViewProps) {
  const [rawLogs, setRawLogs] = useState(SAMPLE_SECURITY_LOGS);
  const [levelFilter, setLevelFilter] = useState<string>("ALL");

  // Chain of Custody form
  const [evidenceName, setEvidenceName] = useState("auth-ssh-lab-excerpt.log");
  const [source, setSource] = useState("WEB-01 / var/log/auth.log");
  const [collector, setCollector] = useState("MOSTOFAJR7");
  const [notes, setNotes] = useState("استخراج دفاعي لمحاولات الدخول الفاشلة.");
  const [hashing, setHashing] = useState(false);

  const parsedLogs = useMemo<NormalizedLogEntry[]>(
    () => normalizeLogs(rawLogs),
    [rawLogs]
  );

  const filteredLogs =
    levelFilter === "ALL"
      ? parsedLogs
      : parsedLogs.filter((l) => l.level === levelFilter);

  const handleRegisterCustody = async () => {
    if (!rawLogs.trim() || !evidenceName.trim() || hashing) return;
    setHashing(true);
    try {
      const sha256 = await computeSha256Hex(rawLogs);
      const item: CustodyItem = {
        id: `cus-${Date.now()}`,
        evidenceName: evidenceName.trim(),
        source: source.trim() || "غير محدد",
        receivedAt: new Date().toISOString(),
        collector: collector.trim() || "operator",
        sha256,
        byteLength: new TextEncoder().encode(rawLogs).length,
        integrityStatus: "verified",
        notes: notes.trim(),
        contentPreview: rawLogs,
      };
      onAddCustody(item);
      onLogAudit({
        actor: "forensics",
        action: "register_custody",
        decision: "info",
        target: item.evidenceName,
        detail: `تم حساب بصمة SHA-256: ${sha256.slice(0, 16)}…`,
        source: "ChainOfCustody",
      });
    } finally {
      setHashing(false);
    }
  };

  const handleReverify = async (item: CustodyItem) => {
    const recomputed = await computeSha256Hex(item.contentPreview);
    const ok = recomputed === item.sha256;
    onUpdateCustodyStatus(item.id, ok ? "verified" : "tampered");
    onLogAudit({
      actor: "forensics",
      action: "verify_custody_sha256",
      decision: ok ? "allow" : "deny",
      target: item.evidenceName,
      detail: ok
        ? "تطابقت بصمة SHA-256 — الدليل سليم."
        : "عدم تطابق البصمة — اشتباه بتعديل المحتوى.",
      source: "ChainOfCustody",
    });
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Raw Logs + Normalization */}
        <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-red-500" />
              <h2 className="text-sm font-semibold text-white">
                توحيد السجلات وبناء الخط الزمني
              </h2>
            </div>
            <button
              type="button"
              onClick={() => setRawLogs(SAMPLE_SECURITY_LOGS)}
              className="text-[11px] text-red-400 hover:text-red-300 cursor-pointer"
            >
              عينة المختبر
            </button>
          </div>

          <textarea
            dir="ltr"
            value={rawLogs}
            onChange={(e) => setRawLogs(e.target.value)}
            rows={8}
            className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 font-mono text-[11px] text-slate-200 leading-relaxed focus:outline-none focus:border-red-500/60"
          />

          <div className="pt-3 border-t border-[#232834] space-y-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <Fingerprint className="w-4 h-4 text-red-500" />
              <span>تسجيل في سلسلة الحيازة (SHA-256 حقيقي)</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <input
                value={evidenceName}
                onChange={(e) => setEvidenceName(e.target.value)}
                placeholder="اسم الدليل"
                className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
              />
              <input
                value={collector}
                onChange={(e) => setCollector(e.target.value)}
                placeholder="المسؤول"
                className="rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
              />
            </div>
            <input
              value={source}
              onChange={(e) => setSource(e.target.value)}
              placeholder="المصدر (مضيف / مسار)"
              className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
            />
            <input
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="ملاحظات الحيازة"
              className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2 text-xs text-white focus:outline-none focus:border-red-500/60"
            />
            <button
              type="button"
              onClick={handleRegisterCustody}
              disabled={hashing}
              className="w-full py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer"
            >
              {hashing
                ? "جاري حساب بصمة SHA-256..."
                : "توليد بصمة SHA-256 وحفظ في الحيازة"}
            </button>
          </div>
        </section>

        {/* Incident Timeline */}
        <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#232834] pb-3">
            <h2 className="text-sm font-semibold text-white">
              الخط الزمني للحوادث ({filteredLogs.length})
            </h2>
            <div className="flex items-center gap-1.5 text-[11px]">
              {["ALL", "ALERT", "ERROR", "WARN", "INFO"].map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setLevelFilter(lvl)}
                  className={`px-2 py-1 rounded font-mono cursor-pointer ${
                    levelFilter === lvl
                      ? "bg-red-600/20 text-red-300 border border-red-500/40"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto">
            {filteredLogs.map((log) => (
              <div
                key={log.id}
                className="rounded-lg border border-[#232834] bg-[#050608] p-3 space-y-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="font-mono text-slate-400" dir="ltr">
                    {log.timestamp} · {log.source}
                  </span>
                  <span
                    className={`font-mono font-semibold ${
                      log.level === "ALERT"
                        ? "text-red-400"
                        : log.level === "ERROR"
                        ? "text-rose-400"
                        : log.level === "WARN"
                        ? "text-amber-400"
                        : "text-slate-400"
                    }`}
                  >
                    {log.level} · {log.eventType}
                  </span>
                </div>
                <div
                  className="font-mono text-[11px] text-slate-200 break-all"
                  dir="ltr"
                >
                  {log.message}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Chain of Custody Table */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#232834] pb-3">
          <h2 className="text-sm font-semibold text-white">
            سجل سلسلة الحيازة الرقمية (Chain of Custody — {custodyItems.length})
          </h2>
          <span className="text-[11px] text-slate-500">
            حساب محلي عبر Web Crypto SHA-256 دون رفع الملفات
          </span>
        </div>

        {custodyItems.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">
            لا توجد أدلة مسجلة في سلسلة الحيازة بعد.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-right border-collapse">
              <thead>
                <tr className="border-b border-[#232834] text-slate-400">
                  <th className="py-2.5 px-3">اسم الدليل</th>
                  <th className="py-2.5 px-3">المصدر / المسؤول</th>
                  <th className="py-2.5 px-3">بصمة SHA-256</th>
                  <th className="py-2.5 px-3">السلامة</th>
                  <th className="py-2.5 px-3">إجراء</th>
                </tr>
              </thead>
              <tbody>
                {custodyItems.map((item) => (
                  <tr
                    key={item.id}
                    className="border-b border-[#232834]/70 hover:bg-white/[0.02]"
                  >
                    <td className="py-3 px-3">
                      <div className="font-semibold text-white">
                        {item.evidenceName}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                        {item.byteLength} bytes · {item.receivedAt.slice(0, 19).replace("T", " ")}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-slate-300 text-[11px]">
                      <div>{item.source}</div>
                      <div className="text-slate-500">{item.collector}</div>
                    </td>
                    <td
                      className="py-3 px-3 font-mono text-[10px] text-slate-300 break-all max-w-xs"
                      dir="ltr"
                    >
                      {item.sha256}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      {item.integrityStatus === "verified" ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          سليم
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-400">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          تم التعديل
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap space-x-2 space-x-reverse">
                      <button
                        type="button"
                        onClick={() => handleReverify(item)}
                        className="text-[11px] text-red-400 hover:text-red-300 cursor-pointer"
                      >
                        إعادة التحقق
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteCustody(item.id)}
                        className="text-slate-500 hover:text-red-400 cursor-pointer align-middle"
                        aria-label="حذف"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
