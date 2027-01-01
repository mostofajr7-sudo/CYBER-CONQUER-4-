import type { PentestSeverity, PentestToolAdapter } from "../types/pentest";

interface NucleiJsonLine {
  "template-id"?: string;
  templateID?: string;
  info?: {
    name?: string;
    severity?: string;
    description?: string;
    remediation?: string;
    classification?: {
      "cve-id"?: string[];
      "cwe-id"?: string[];
    };
  };
  "matched-at"?: string;
  host?: string;
  type?: string;
  "extracted-results"?: string[];
}

function normalizeSeverity(raw?: string): PentestSeverity {
  const s = (raw ?? "info").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "info";
}

function scrubSensitiveSnippets(text: string): { clean: string; count: number } {
  let count = 0;
  const clean = text
    .replace(/(bearer\s+|token\s*[:=]\s*|api[_-]?key\s*[:=]\s*)[^\s"',;]+/gi, (_m, p: string) => {
      count += 1;
      return `${p}[REDACTED_SECRET]`;
    })
    .replace(/("(?:curl-command|request|response)"\s*:\s*)"(?:\\.|[^"\\])*"/gi, (_m, p: string) => {
      count += 1;
      return `${p}"[RAW_HTTP_PAYLOAD_STRIPPED]"`;
    })
    .replace(/^(curl-command|request|response)\s*[:=]\s*[^\n]{0,200}$/gim, () => {
      count += 1;
      return "[RAW_HTTP_PAYLOAD_STRIPPED]";
    });
  return { clean, count };
}

export const nucleiAdapter: PentestToolAdapter = {
  id: "nuclei",
  name: "Nuclei Report Adapter",
  version: "1.0.0-passive",
  category: "تحليل وتطبيع تقارير قوالب Nuclei",
  acceptedFormats: "Nuclei JSONL / TXT Export",
  safetyNote:
    "وضع تحليل التقارير المستوردة فقط: يقرأ مخرجات JSONL أو TXT، يستخرج معرّفات القوالب وCWE/CVE، يزيل الحمولات أو التوكنات المكشوفة تلقائياً، ولا يرسل أي طلبات أو فحوصات نشطة.",
  sampleReport: `{"template-id":"http-missing-security-headers","info":{"name":"Missing Content-Security-Policy Header","severity":"low","description":"Target response lacks a strict CSP header.","classification":{"cwe-id":["CWE-693"]}},"matched-at":"https://app.lab.internal","type":"http"}
{"template-id":"exposed-git-config","info":{"name":"Exposed .git/config File","severity":"medium","description":"Git configuration file appears publicly readable.","classification":{"cwe-id":["CWE-538"]}},"matched-at":"https://app.lab.internal/.git/config","type":"http"}
[cve-example] [http] [high] https://app.lab.internal/status [CVE-2025-0001]`,
  parseReport(rawInput, defaultTarget) {
    const { clean, count } = scrubSensitiveSnippets(rawInput);
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    const lines = clean
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 4);

    lines.slice(0, 80).forEach((line) => {
      if (line.startsWith("{") && line.endsWith("}")) {
        try {
          const parsed = JSON.parse(line) as NucleiJsonLine;
          const templateId = parsed["template-id"] ?? parsed.templateID ?? "nuclei-template";
          const target = parsed["matched-at"] ?? parsed.host ?? defaultTarget;
          const cve = parsed.info?.classification?.["cve-id"]?.[0];
          const cwe = parsed.info?.classification?.["cwe-id"]?.[0];
          const sev = normalizeSeverity(parsed.info?.severity);
          const title = parsed.info?.name ?? templateId;
          findings.push({
            adapterId: "nuclei",
            adapterVersion: nucleiAdapter.version,
            title,
            target,
            severity: sev,
            cwe: cwe ?? (cve ? undefined : "CWE-200"),
            cve,
            templateId,
            summary:
              parsed.info?.description ??
              `ملاحظة مستوردة من قالب Nuclei (${templateId}) تتطلب تحققاً بشرياً من السياق والإصدار.`,
            evidenceSnippet: `template=${templateId} target=${target} protocol=${parsed.type ?? "unknown"}${cve ? ` cve=${cve}` : ""}`,
            remediation:
              parsed.info?.remediation ??
              "تحقق يدوياً من وجود الحالة على الأصل المصرّح به، ثم طبّق التحديث أو ضبط الترويسات والأذونات وفق توصية المرجع القياسي.",
            redactedItems: count,
          });
          return;
        } catch {
          // fall through to TXT parsing
        }
      }

      // Standard Nuclei TXT line format: [template-id] [protocol] [severity] target [extra]
      const txtMatch = line.match(
        /^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$/
      );
      if (txtMatch) {
        const [, templateId, protocol, sevRaw, target, extra = ""] = txtMatch;
        const cveMatch = extra.match(/CVE-\d{4}-\d{4,}/i);
        const cweMatch = extra.match(/CWE-\d+/i);
        findings.push({
          adapterId: "nuclei",
          adapterVersion: nucleiAdapter.version,
          title: `ملاحظة قالب Nuclei: ${templateId}`,
          target: target || defaultTarget,
          severity: normalizeSeverity(sevRaw),
          cwe: cweMatch?.[0]?.toUpperCase(),
          cve: cveMatch?.[0]?.toUpperCase(),
          templateId,
          summary: `نتيجة مستوردة عبر قالب ${templateId} (${protocol}) — يلزم التحقق البشري قبل التصنيف النهائي.`,
          evidenceSnippet: `template=${templateId} target=${target} protocol=${protocol}`,
          remediation:
            "راجع الملاحظة مع مالك الخدمة، تحقق من الإصدار الفعلي والسياق، وعالج السبب الجذري ثم أعد الاختبار.",
          redactedItems: count,
        });
      }
    });

    return {
      findings,
      redactedSecretsCount: count,
      parserSummary: `استُخرجت وطُبِّعت ${findings.length} ملاحظة من تقرير Nuclei (تجريد ${count} جزءاً حساساً).`,
    };
  },
};
