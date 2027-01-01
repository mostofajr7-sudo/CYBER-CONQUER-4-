import type { PentestToolAdapter } from "../types/pentest";

const SENSITIVE_PATH_REGEX =
  /(\.env|\.git|backup|\.sql|\.bak|admin|phpinfo|config|swagger|debug|actuator)/i;

export const ffufAdapter: PentestToolAdapter = {
  id: "ffuf",
  name: "FFUF Discovery Adapter",
  version: "1.0.0-passive",
  category: "تحليل نتائج اكتشاف مسارات تطبيقات الويب",
  acceptedFormats: "FFUF JSON / Text Output",
  safetyNote:
    "وضع التحليل السلبي فقط: يحلل مخرجات الاكتشاف ضمن النطاق المعتمد ويبرز المسارات الحساسة دون تنفيذ أي فحص أو إرسال طلبات.",
  sampleReport: `/.env [Status: 200, Size: 418, Words: 24, Lines: 18]
/admin/login [Status: 403, Size: 1240, Words: 95, Lines: 32]
/backup.zip [Status: 200, Size: 54210, Words: 320, Lines: 110]`,
  parseReport(rawInput, defaultTarget) {
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];
    const parsedJson = (() => {
      try {
        return JSON.parse(rawInput) as {
          results?: Array<{
            url?: string;
            input?: { FUZZ?: string };
            status?: number;
            length?: number;
          }>;
        };
      } catch {
        return null;
      }
    })();

    if (parsedJson?.results && Array.isArray(parsedJson.results)) {
      parsedJson.results.slice(0, 60).forEach((r) => {
        const path = r.url ?? r.input?.FUZZ ?? "/";
        const status = Number(r.status ?? 0);
        const sensitive = SENSITIVE_PATH_REGEX.test(path);
        const severity =
          sensitive && status >= 200 && status < 300
            ? "high"
            : sensitive
            ? "medium"
            : status >= 200 && status < 300
            ? "low"
            : "info";
        findings.push({
          adapterId: "ffuf",
          adapterVersion: ffufAdapter.version,
          title: sensitive
            ? `مسار حساس مكتشف (${path})`
            : `مسار ويب مكتشف (${path})`,
          target: r.url ?? defaultTarget,
          severity,
          cwe: sensitive ? "CWE-538" : "CWE-200",
          summary: `HTTP ${status} · الحجم ${r.length ?? 0} بايت. راجع صلاحيات الوصول والتكشف غير المقصود للملفات.`,
          evidenceSnippet: `path=${path} status=${status} size=${r.length ?? 0}`,
          remediation: sensitive
            ? "امنع الوصول العام إلى ملفات الإعداد والنسخ الاحتياطية ولوحات الإدارة عبر قواعد خادم الويب وجدار التطبيقات (WAF)."
            : "تأكد أن هذا المسار مقصود للنشر ولا يكشف بيانات داخلية أو إصدارات حساسة.",
          redactedItems: 0,
        });
      });
    } else {
      const lines = rawInput
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 4);
      lines.slice(0, 60).forEach((line) => {
        const pathMatch = line.match(/^(\/?[^\s\[]+)/);
        const statusMatch = line.match(/Status:\s*(\d{3})/i);
        const sizeMatch = line.match(/Size:\s*(\d+)/i);
        const path = pathMatch?.[1] ?? line.slice(0, 40);
        const status = Number(statusMatch?.[1] ?? 0);
        const sensitive = SENSITIVE_PATH_REGEX.test(path);
        findings.push({
          adapterId: "ffuf",
          adapterVersion: ffufAdapter.version,
          title: sensitive
            ? `مسار حساس مكتشف (${path})`
            : `مورد ويب مكتشف (${path})`,
          target: `${defaultTarget}${path.startsWith("/") ? path : `/${path}`}`,
          severity:
            sensitive && status === 200
              ? "high"
              : sensitive
              ? "medium"
              : "info",
          cwe: sensitive ? "CWE-538" : "CWE-200",
          summary: `رمز الاستجابة: ${status || "غير محدد"} · الحجم: ${
            sizeMatch?.[1] ?? "—"
          } بايت.`,
          evidenceSnippet: line.slice(0, 240),
          remediation: sensitive
            ? "أزل الملفات الحساسة أو النسخ الاحتياطية من مجلد الويب العام، واضبط سياسات المنع (Deny All) على الخادم."
            : "راجع حاجة التطبيق لإتاحة هذا المسار وتأكد من عدم تسريب تفاصيل تقنية.",
          redactedItems: 0,
        });
      });
    }

    return {
      findings,
      redactedSecretsCount: 0,
      parserSummary: `استُخرجت ${findings.length} نتيجة مسار/مورد من تقرير FFUF.`,
    };
  },
};
