import type { PentestToolAdapter } from "../types/pentest";

function stripPayloads(text: string): { clean: string; count: number } {
  let count = 0;
  const clean = text
    .replace(/Payload:\s*[^\n]+/gi, () => {
      count += 1;
      return "Payload: [PAYLOAD_STRIPPED_DEFENSIVE_MODE]";
    })
    .replace(
      /(union\s+all\s+select|or\s+1=1|sleep\(\d+\)|benchmark\()/gi,
      () => {
        count += 1;
        return "[SQLI_PATTERN_REDACTED]";
      }
    );
  return { clean, count };
}

export const sqlmapAdapter: PentestToolAdapter = {
  id: "sqlmap",
  name: "SQLmap Report Adapter",
  version: "1.0.0-passive",
  category: "مراجعة تقارير SQL Injection وCWE-89",
  acceptedFormats: "Text / JSON Report",
  safetyNote:
    "وضع مراجعة التقارير الدفاعية فقط: يحذف نصوص الحمولات الهجومية تلقائياً ويوثق المعاملات المتأثرة وإصلاحها بالاستعلامات المعلّمة (Parameterized Queries).",
  sampleReport: `URL: https://app.lab.internal/items?id=12
Parameter: id (GET)
Type: boolean-based blind
Title: AND boolean-based blind - WHERE or HAVING clause
DBMS: PostgreSQL
Payload: id=12 AND 1=1`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = stripPayloads(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    const urlMatch = clean.match(/URL:\s*(\S+)/i);
    const paramMatches = Array.from(clean.matchAll(/Parameter:\s*([^\n]+)/gi));
    const typeMatches = Array.from(clean.matchAll(/Type:\s*([^\n]+)/gi));
    const dbmsMatch = clean.match(/DBMS:\s*([^\n]+)/i);
    const target = urlMatch?.[1] ?? defaultTarget;

    if (paramMatches.length > 0) {
      paramMatches.forEach((m, idx) => {
        const param = m[1].trim();
        const typeStr = typeMatches[idx]?.[1]?.trim() ?? "SQL Injection indicator";
        findings.push({
          adapterId: "sqlmap",
          adapterVersion: sqlmapAdapter.version,
          title: `مؤشر حقن SQL محتمل في المعامل ${param}`,
          target,
          severity: "high",
          cwe: "CWE-89",
          summary: `نوع الملاحظة: ${typeStr}${
            dbmsMatch ? ` · قاعدة البيانات المذكورة: ${dbmsMatch[1].trim()}` : ""
          }. تم تجريد الحمولة الهجومية وتلزم مراجعة الشيفرة المصدرية للتحقق.`,
          evidenceSnippet: `target=${target} parameter=${param} type=${typeStr}`,
          remediation:
            "استبدل دمج النصوص في SQL باستعلامات معلّمة (Prepared / Parameterized Queries)، طبّق التحقق الصارم من الأنواع، واستخدم أقل صلاحيات ممكنة لحساب قاعدة البيانات.",
          redactedItems: count,
        });
      });
    } else {
      const blocks = clean
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 8);
      if (blocks.length > 0) {
        findings.push({
          adapterId: "sqlmap",
          adapterVersion: sqlmapAdapter.version,
          title: "ملاحظة مستوردة من تقرير SQLmap",
          target,
          severity: /injectable|vulnerable|critical|cwe-89/i.test(clean)
            ? "high"
            : "medium",
          cwe: "CWE-89",
          summary:
            "تم استيراد التقرير وتجريد أي أنماط حمولة تلقائياً — راجع الدليل في الشيفرة المصدرية لتأكيد الحالة.",
          evidenceSnippet: blocks.slice(0, 4).join(" | ").slice(0, 260),
          remediation:
            "تحقق من الاستعلامات البرمجية واستخدم ORM آمن أو Prepared Statements مع اختبارات إعادة تحقق داخل بيئة الاختبار.",
          redactedItems: count,
        });
      }
    }

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `استُخرجت ${findings.length} ملاحظة من تقرير SQLmap (جُرّدت ${count} حمولة تلقائياً).`,
    };
  },
};
