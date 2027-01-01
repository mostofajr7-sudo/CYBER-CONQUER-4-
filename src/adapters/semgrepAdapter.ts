import type { PentestSeverity, PentestToolAdapter } from "../types/pentest";

interface SemgrepJsonResult {
  check_id?: string;
  path?: string;
  start?: { line?: number };
  extra?: {
    message?: string;
    severity?: string;
    fix?: string;
    metadata?: {
      cwe?: string | string[];
      owasp?: string | string[];
    };
  };
}

function mapSemgrepSeverity(raw?: string): PentestSeverity {
  const s = (raw ?? "warning").toLowerCase();
  if (s === "critical" || s === "blocker") return "critical";
  if (s === "error" || s === "high") return "high";
  if (s === "warning" || s === "medium") return "medium";
  if (s === "info" || s === "low") return "low";
  return "medium";
}

function redactInlineSecrets(input: string): { clean: string; count: number } {
  let count = 0;
  const clean = input.replace(
    /(api[_-]?key|token|secret|password|bearer)(\s*[:=]\s*["']?)[^\s"',;}]{4,}/gi,
    (_m, k: string, sep: string) => {
      count += 1;
      return `${k}${sep}[REDACTED_SECRET]`;
    }
  );
  return { clean, count };
}

export const semgrepAdapter: PentestToolAdapter = {
  id: "semgrep",
  name: "Semgrep SAST Adapter",
  version: "1.0.0-passive",
  category: "تحليل تقارير فحص الكود الثابت SAST",
  acceptedFormats: "Semgrep JSON / TXT Export",
  safetyNote:
    "وضع تحليل تقارير Semgrep فقط: يقرأ ملفات JSON أو TXT، يستخرج القواعد وأرقام الأسطر وCWE، يزيل الأسرار إن وُجدت، ولا يشغّل أي أوامر فحص.",
  sampleReport: `{"results":[{"check_id":"javascript.express.security.audit.sqli.node-postgres-sqli","path":"src/api/users.ts","start":{"line":42},"extra":{"message":"Unsanitized user input concatenated into SQL query.","severity":"ERROR","fix":"Use parameterized query ($1) instead of string concatenation.","metadata":{"cwe":["CWE-89: SQL Injection"]}}},{"check_id":"generic.secrets.security.detected-api-key","path":"config/dev.env","start":{"line":7},"extra":{"message":"Hardcoded credential pattern token=sk_test_1234567890","severity":"WARNING","metadata":{"cwe":["CWE-798"]}}}]}`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = redactInlineSecrets(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    try {
      const parsed = JSON.parse(clean) as { results?: SemgrepJsonResult[] };
      if (Array.isArray(parsed.results)) {
        for (const item of parsed.results.slice(0, 80)) {
          const checkId = item.check_id ?? "semgrep-rule";
          const lineNum = item.start?.line ?? 1;
          const filePath = item.path ?? defaultTarget;
          const rawCwe = Array.isArray(item.extra?.metadata?.cwe)
            ? item.extra?.metadata?.cwe[0]
            : item.extra?.metadata?.cwe;
          const cweMatch = typeof rawCwe === "string" ? rawCwe.match(/CWE-\d+/i)?.[0] : undefined;

          findings.push({
            adapterId: "semgrep",
            adapterVersion: semgrepAdapter.version,
            title: `SAST: ${checkId.split(".").slice(-2).join(".")}`,
            target: `${filePath}:${lineNum}`,
            severity: mapSemgrepSeverity(item.extra?.severity),
            cwe: cweMatch?.toUpperCase() ?? "CWE-703",
            templateId: checkId,
            summary:
              item.extra?.message ??
              `ملاحظة تحليل ثابت من قاعدة ${checkId} في الملف ${filePath} عند السطر ${lineNum}.`,
            evidenceSnippet: `rule=${checkId} file=${filePath} line=${lineNum}`,
            remediation:
              item.extra?.fix ??
              "راجع السطر المحدد في الكود المصدري وطبّق التحقق من المدخلات أو البديل البرمجي الآمن.",
            redactedItems: count,
          });
        }
      }
    } catch {
      const lines = clean.split(/\r?\n/);
      for (const line of lines) {
        const match = line.match(/^([^\s:]+):(\d+)\s+\[(ERROR|WARNING|INFO|HIGH|MEDIUM|LOW)\]\s+(.+)$/i);
        if (match && findings.length < 80) {
          findings.push({
            adapterId: "semgrep",
            adapterVersion: semgrepAdapter.version,
            title: `SAST: ${match[4].slice(0, 80)}`,
            target: `${match[1]}:${match[2]}`,
            severity: mapSemgrepSeverity(match[3]),
            cwe: "CWE-703",
            summary: match[4],
            evidenceSnippet: `file=${match[1]} line=${match[2]} level=${match[3]}`,
            remediation: "افحص السطر المذكور وأعد كتابة التدفق باستخدام دوال مأمونة.",
            redactedItems: count,
          });
        }
      }
    }

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `استُخرجت ${findings.length} ملاحظة من تقرير Semgrep SAST (تنقية ${count} قيمة حساسة).`,
    };
  },
};
