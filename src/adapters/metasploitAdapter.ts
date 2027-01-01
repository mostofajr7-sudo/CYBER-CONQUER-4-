import type { PentestToolAdapter } from "../types/pentest";

function scrubSensitive(text: string): { clean: string; count: number } {
  let count = 0;
  const clean = text
    .replace(
      /(password|passwd|pwd|secret|token|lhost_key|session_id)\s*[:=]\s*["']?[^\s"'<>]+["']?/gi,
      (_m, key: string) => {
        count += 1;
        return `${key}=[REDACTED]`;
      }
    )
    .replace(/(payload|shellcode|msfvenom)\s*[:=][^\n]+/gi, () => {
      count += 1;
      return "[PAYLOAD_STRIPPED_FOR_SAFETY]";
    });
  return { clean, count };
}

export const metasploitAdapter: PentestToolAdapter = {
  id: "metasploit",
  name: "Metasploit Framework Adapter",
  version: "1.0.0-passive",
  category: "نتائج التقييم المصرح به والخدمات",
  acceptedFormats: "JSON / Text / XML Export",
  safetyNote:
    "وضع التحليل السلبي فقط: يستورد تقارير وبيانات التقييم المصرح به ويحذف أي حمولات أو بيانات اعتماد تلقائياً — لا ينفذ أوامر استغلال.",
  sampleReport: `Host: 192.168.10.10 | Service: ssh/22 | Module: auxiliary/scanner/ssh/ssh_version | Status: OpenSSH 8.2p1 | Note: Verify patch level
Host: 192.168.10.14 | Service: smb/445 | Module: auxiliary/scanner/smb/smb_version | Severity: high | Note: Legacy SMB signing disabled`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = scrubSensitive(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    const tryJson = (() => {
      try {
        return JSON.parse(clean) as unknown;
      } catch {
        return null;
      }
    })();

    if (Array.isArray(tryJson)) {
      tryJson.forEach((item) => {
        if (!item || typeof item !== "object") return;
        const row = item as Record<string, unknown>;
        const host = String(row.host ?? row.ip ?? defaultTarget).trim();
        const mod = String(row.module ?? row.name ?? "Assessment Item").trim();
        const sevRaw = String(row.severity ?? "medium").toLowerCase();
        const severity =
          sevRaw === "critical" || sevRaw === "high" || sevRaw === "low" || sevRaw === "info"
            ? sevRaw
            : "medium";
        findings.push({
          adapterId: "metasploit",
          adapterVersion: metasploitAdapter.version,
          title: `Metasploit Report: ${mod}`,
          target: host,
          severity,
          cwe: row.cwe ? String(row.cwe) : "CWE-200",
          summary: String(
            row.note ?? row.summary ?? "ملاحظة مستوردة من تقرير تقييم مصرح به تتطلب تحققاً بشرياً."
          ),
          evidenceSnippet: `host=${host} service=${String(row.service ?? "n/a")} module=${mod}`,
          remediation:
            "تحقق من إصدار الخدمة وطبق آخر التحديثات الأمنية وقيود الوصول داخل الشبكة قبل إغلاق النتيجة.",
          redactedItems: count,
        });
      });
    } else {
      const lines = clean
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 8);
      lines.forEach((line) => {
        const hostMatch = line.match(/(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9.-]+\.[a-z]{2,})/i);
        const modMatch = line.match(/Module:\s*([^|]+)/i);
        const svcMatch = line.match(/Service:\s*([^|]+)/i);
        const isHigh = /high|critical|disabled|vuln|unauth/i.test(line);
        const isCritical = /critical|rce/i.test(line);
        findings.push({
          adapterId: "metasploit",
          adapterVersion: metasploitAdapter.version,
          title: modMatch
            ? `Metasploit: ${modMatch[1].trim()}`
            : `Metasploit Service Note (${svcMatch?.[1]?.trim() ?? "host"})`,
          target: hostMatch?.[1] ?? defaultTarget,
          severity: isCritical ? "critical" : isHigh ? "high" : "medium",
          cwe: "CWE-16",
          summary:
            "ملاحظة مهيّأة من تقرير Metasploit — يلزم تأكيد يدوي لتمييز الثغرة المؤكدة عن الملاحظة المعلوماتية.",
          evidenceSnippet: line.slice(0, 260),
          remediation:
            "راجع إعدادات الخدمة المصاحبة، عطّل البروتوكولات القديمة، ووثّق التحقق الدفاعي بعد التحديث.",
          redactedItems: count,
        });
      });
    }

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `استُخرجت ${findings.length} ملاحظة من تقرير Metasploit (حُذفت ${count} عناصر حساسة تلقائياً).`,
    };
  },
};
