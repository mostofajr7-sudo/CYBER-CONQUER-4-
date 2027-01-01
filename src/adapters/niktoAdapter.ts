import type { PentestSeverity, PentestToolAdapter } from "../types/pentest";

function inferNiktoSeverity(line: string): PentestSeverity {
  const lower = line.toLowerCase();
  if (lower.includes(".env") || lower.includes(".git") || lower.includes("sql") || lower.includes("remote code")) {
    return "high";
  }
  if (lower.includes("header") || lower.includes("x-frame-options") || lower.includes("x-content-type-options") || lower.includes("directory indexing")) {
    return "medium";
  }
  if (lower.includes("server:") || lower.includes("cookie") || lower.includes("outdated")) {
    return "low";
  }
  return "info";
}

function scrubNiktoTokens(raw: string): { clean: string; count: number } {
  let count = 0;
  const clean = raw.replace(/(cookie|authorization|token|password)\s*[:=]\s*[^\s;,\n]{4,}/gi, (_m, k: string) => {
    count += 1;
    return `${k}=[REDACTED_SECRET]`;
  });
  return { clean, count };
}

export const niktoAdapter: PentestToolAdapter = {
  id: "nikto",
  name: "Nikto Web Server Report Adapter",
  version: "1.0.0-passive",
  category: "تحليل تقارير خوادم الويب والترويسات",
  acceptedFormats: "Nikto JSON / TXT Export",
  safetyNote:
    "وضع قراءة تقارير Nikto المستوردة فقط: يستخرج الملاحظات والترويسات المفقودة والمسارات المكشوفة دون إطلاق أي فحص نشط.",
  sampleReport: `- Nikto v2.5.0
+ Target Host: app.lab.internal
+ The anti-clickjacking X-Frame-Options header is not present.
+ The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type.
+ /admin-backup/: Directory indexing found.`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = scrubNiktoTokens(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    try {
      const json = JSON.parse(clean) as {
        host?: string;
        vulnerabilities?: Array<{ id?: string; msg?: string; url?: string; OSVDB?: string }>;
      };
      if (Array.isArray(json.vulnerabilities)) {
        const host = json.host ?? defaultTarget;
        for (const v of json.vulnerabilities.slice(0, 80)) {
          const msg = v.msg ?? "Nikto web configuration finding";
          findings.push({
            adapterId: "nikto",
            adapterVersion: niktoAdapter.version,
            title: msg.slice(0, 110),
            target: `${host}${v.url ?? ""}`,
            severity: inferNiktoSeverity(msg),
            cwe: msg.toLowerCase().includes("header") ? "CWE-693" : "CWE-200",
            templateId: v.OSVDB ?? v.id ?? "nikto-item",
            summary: msg,
            evidenceSnippet: `osvdb=${v.OSVDB ?? "n/a"} path=${v.url ?? "/"}`,
            remediation: "تحقق من إعدادات خادم الويب وفعّل الترويسات الأمنية وعطّل فهرسة المجلدات.",
            redactedItems: count,
          });
        }
      }
    } catch {
      let targetHost = defaultTarget;
      for (const rawLine of clean.split(/\r?\n/)) {
        const line = rawLine.trim();
        const hostMatch = line.match(/^\+\s*Target\s+(?:Host|IP):\s*(\S+)/i);
        if (hostMatch) {
          targetHost = hostMatch[1] ?? defaultTarget;
          continue;
        }
        if (line.startsWith("+ ") && !/^(\+\s*(Start Time|End Time|Target Port|Target IP|Target Host|Server:))/i.test(line)) {
          if (findings.length >= 80) break;
          const body = line.slice(2).trim();
          findings.push({
            adapterId: "nikto",
            adapterVersion: niktoAdapter.version,
            title: body.slice(0, 110),
            target: targetHost,
            severity: inferNiktoSeverity(body),
            cwe: body.toLowerCase().includes("header") ? "CWE-693" : "CWE-200",
            summary: body,
            evidenceSnippet: body.slice(0, 180),
            remediation: "أصلح إعداد خادم الويب (CSP/XFO/NOSNIFF أو تعطيل Directory Indexing) ثم أعد التحقق سلبياً.",
            redactedItems: count,
          });
        }
      }
    }

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `طُبّعت ${findings.length} ملاحظة خادم ويب من تقرير Nikto (تنقية ${count} عنصر حساس).`,
    };
  },
};
