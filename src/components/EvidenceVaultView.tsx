import { useState } from "react";
import {
  CheckCircle2,
  Download,
  Lock,
  ShieldAlert,
  Unlock,
} from "lucide-react";
import type { AuditLogEntry } from "../types/conquer";
import type { EncryptedBackupEnvelope } from "../types/expansion";
import {
  decryptWorkspaceBackup,
  encryptWorkspaceBackup,
} from "../utils/cryptoVault";

interface EvidenceVaultViewProps {
  workspaceJson: string;
  onRestoreJson: (jsonText: string) => void;
  onLogAudit: (entry: Omit<AuditLogEntry, "id" | "timestamp">) => void;
}

export function EvidenceVaultView({
  workspaceJson,
  onRestoreJson,
  onLogAudit,
}: EvidenceVaultViewProps) {
  const [encPass, setEncPass] = useState("");
  const [decPass, setDecPass] = useState("");
  const [encBusy, setEncBusy] = useState(false);
  const [decBusy, setDecBusy] = useState(false);
  const [envelopeInput, setEnvelopeInput] = useState("");
  const [statusMsg, setStatusMsg] = useState<{
    ok: boolean;
    text: string;
  } | null>(null);

  const handleExportEncrypted = async () => {
    if (encPass.length < 6) {
      setStatusMsg({
        ok: false,
        text: "يرجى إدخال كلمة مرور من 6 أحرف على الأقل للتشفير المحلي.",
      });
      return;
    }
    setEncBusy(true);
    setStatusMsg(null);
    try {
      const env = await encryptWorkspaceBackup(workspaceJson, encPass);
      const serialized = JSON.stringify(env, null, 2);
      const blob = new Blob([serialized], {
        type: "application/json;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `conquer4-vault-${new Date()
        .toISOString()
        .slice(0, 10)}.vault.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setEnvelopeInput(serialized);
      setStatusMsg({
        ok: true,
        text: `تم تشفير وتنزيل الخزنة محلياً (AES-GCM-256) · بصمة SHA-256: ${env.plaintextSha256.slice(
          0,
          16
        )}…`,
      });
      onLogAudit({
        actor: "forensics",
        action: "export_encrypted_vault",
        decision: "info",
        target: "workspace.vault.json",
        detail: "تصدير نسخة احتياطية مشفّرة محلياً عبر AES-GCM-256.",
        source: "EvidenceVault",
      });
    } catch (err: unknown) {
      setStatusMsg({
        ok: false,
        text: err instanceof Error ? err.message : "فشل التشفير المحلي.",
      });
    } finally {
      setEncBusy(false);
    }
  };

  const handleRestoreEncrypted = async () => {
    if (!envelopeInput.trim() || !decPass) {
      setStatusMsg({
        ok: false,
        text: "أدخل محتوى ملف الخزنة وكلمة المرور للاستعادة.",
      });
      return;
    }
    setDecBusy(true);
    setStatusMsg(null);
    try {
      const parsed = JSON.parse(envelopeInput) as EncryptedBackupEnvelope;
      const { plaintext, hashVerified } = await decryptWorkspaceBackup(
        parsed,
        decPass
      );
      if (!hashVerified) {
        throw new Error("عدم تطابق بصمة SHA-256 بعد فك التشفير.");
      }
      onRestoreJson(plaintext);
      setStatusMsg({
        ok: true,
        text: "تم فك التشفير والتحقق من البصمة واستعادة مساحة العمل بنجاح.",
      });
      onLogAudit({
        actor: "forensics",
        action: "restore_encrypted_vault",
        decision: "allow",
        target: "workspace",
        detail: "استعادة نسخة احتياطية مشفرة مع تطابق SHA-256.",
        source: "EvidenceVault",
      });
    } catch (err: unknown) {
      setStatusMsg({
        ok: false,
        text:
          err instanceof Error
            ? `تعذر فك التشفير أو الاستعادة: ${err.message}`
            : "كلمة مرور غير صحيحة أو ملف تالف.",
      });
    } finally {
      setDecBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
            <Lock className="w-4 h-4 text-red-500" />
            <div>
              <h2 className="text-sm font-semibold text-white">
                تشفير وتصدير خزنة الأدلة والنسخ الاحتياطي
              </h2>
              <p className="text-[11px] text-slate-400">
                Web Crypto AES-GCM-256 + PBKDF2-SHA256 داخل المتصفح — كلمة المرور لا تغادر جهازك.
              </p>
            </div>
          </div>

          <input
            type="password"
            value={encPass}
            onChange={(e) => setEncPass(e.target.value)}
            placeholder="كلمة مرور التشفير (6 أحرف على الأقل)..."
            className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2.5 text-xs text-white"
          />

          <button
            type="button"
            onClick={handleExportEncrypted}
            disabled={encBusy}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:bg-slate-800 text-white text-xs font-semibold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>
              {encBusy
                ? "جاري التشفير..."
                : "تشفير وتنزيل نسخة .vault.json"}
            </span>
          </button>
        </section>

        <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
            <Unlock className="w-4 h-4 text-red-500" />
            <div>
              <h2 className="text-sm font-semibold text-white">
                فك التشفير والاستعادة مع تحقق SHA-256
              </h2>
              <p className="text-[11px] text-slate-400">
                الصق محتوى ملف الخزنة المشفّر وأدخل كلمة المرور لاستعادة الجلسة.
              </p>
            </div>
          </div>

          <textarea
            dir="ltr"
            value={envelopeInput}
            onChange={(e) => setEnvelopeInput(e.target.value)}
            rows={5}
            placeholder='{"format": "CYBER_CONQUER4_VAULT_V1", ...}'
            className="w-full rounded-lg border border-[#232834] bg-[#050608] p-3 font-mono text-[11px] text-slate-200"
          />

          <input
            type="password"
            value={decPass}
            onChange={(e) => setDecPass(e.target.value)}
            placeholder="كلمة مرور فك التشفير..."
            className="w-full rounded-lg border border-[#232834] bg-[#050608] px-3 py-2.5 text-xs text-white"
          />

          <button
            type="button"
            onClick={handleRestoreEncrypted}
            disabled={decBusy}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg border border-red-500/40 bg-red-600/15 hover:bg-red-600/25 text-red-200 text-xs font-semibold cursor-pointer"
          >
            <Unlock className="w-3.5 h-3.5" />
            <span>
              {decBusy ? "جاري فك التشفير..." : "فك التشفير واستعادة المساحة"}
            </span>
          </button>
        </section>
      </div>

      {statusMsg && (
        <div
          className={`rounded-lg border p-3.5 text-xs flex items-center gap-2 ${
            statusMsg.ok
              ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-200"
              : "border-red-500/40 bg-red-950/30 text-red-200"
          }`}
        >
          {statusMsg.ok ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 shrink-0" />
          )}
          <span>{statusMsg.text}</span>
        </div>
      )}
    </div>
  );
}
