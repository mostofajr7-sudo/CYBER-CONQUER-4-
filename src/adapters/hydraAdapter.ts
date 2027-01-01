import type { PentestToolAdapter } from "../types/pentest";

/**
 * Strips ALL discovered/attempted passwords from Hydra authentication audit logs
 * immediately upon ingestion so credentials are NEVER persisted or displayed.
 */
function scrubCredentials(text: string): { clean: string; count: number } {
  let count = 0;
  const clean = text
    .replace(
      /(password|pass|pwd)\s*[:=]\s*\S+/gi,
      (_m, key: string) => {
        count += 1;
        return `${key}: [REDACTED_CRED]`;
      }
    )
    .replace(
      /(login|user):\s*(\S+)\s+password:\s*\S+/gi,
      (_m, uKey: string, userVal: string) => {
        count += 1;
        return `${uKey}: ${userVal} password: [REDACTED_CRED]`;
      }
    );
  return { clean, count };
}

export const hydraAdapter: PentestToolAdapter = {
  id: "hydra",
  name: "Hydra Auth-Policy Adapter",
  version: "1.0.0-passive",
  category: "تدقيق سياسات المصادقة وكلمات المرور",
  acceptedFormats: "Text / JSON Audit Log",
  safetyNote:
    "وضع تحليل تقارير التدقيق فقط: يخفي كافة كلمات المرور فور الاستيراد ([REDACTED_CRED]) ويركز على ضعف سياسة المصادقة وتفعيل MFA وقفل الحسابات.",
  sampleReport: `[22][ssh] host: 192.168.10.10   login: audit_user   password: SamplePassword123
[80][http-post-form] host: 192.168.10.12   login: portal_test   status: no lockout after 20 attempts`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = scrubCredentials(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    const lines = clean
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 6);

    lines.forEach((line) => {
      const hostMatch = line.match(/host:\s*(\S+)/i);
      const svcMatch = line.match(/\]\[([^\]]+)\]/);
      const target = hostMatch?.[1] ?? defaultTarget;
      const service = svcMatch?.[1] ?? "auth";
      const weakCredFound = /\[REDACTED_CRED\]/i.test(line);
      const noLockout = /no lockout|rate limit|attempts/i.test(line);

      findings.push({
        adapterId: "hydra",
        adapterVersion: hydraAdapter.version,
        title: weakCredFound
          ? `ضعف سياسة كلمة المرور على ${service}`
          : noLockout
          ? `غياب تقييد المحاولات على ${service}`
          : `ملاحظة تدقيق مصادقة (${service})`,
        target,
        severity: weakCredFound ? "high" : noLockout ? "medium" : "info",
        cwe: weakCredFound ? "CWE-521" : "CWE-307",
        summary: weakCredFound
          ? "أشار تقرير تدقيق المصادقة إلى قبول اعتماد ضعيف (تم إخفاء كلمة المرور تلقائياً لحماية البيانات)."
          : "رُصد مؤشر على حاجة الخدمة لتعزيز ضوابط Rate Limiting وقفل الحسابات.",
        evidenceSnippet: line.slice(0, 240),
        remediation:
          "فعّل المصادقة متعددة العوامل (MFA)، سياسة كلمات مرور قوية، وتقييد المحاولات (Fail2Ban / Rate Limiting) على جميع واجهات الدخول.",
        redactedItems: count,
      });
    });

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `استُخرجت ${findings.length} ملاحظة مصادقة من Hydra (أُخفيت ${count} كلمة مرور فوراً).`,
    };
  },
};
