import type { PentestSeverity, PentestToolAdapter } from "../types/pentest";

interface TrivyVuln {
  VulnerabilityID?: string;
  PkgName?: string;
  InstalledVersion?: string;
  FixedVersion?: string;
  Severity?: string;
  Title?: string;
  Description?: string;
  CweIDs?: string[];
}

interface TrivyResultBlock {
  Target?: string;
  Vulnerabilities?: TrivyVuln[];
}

function mapTrivySeverity(raw?: string): PentestSeverity {
  const s = (raw ?? "UNKNOWN").toUpperCase();
  if (s === "CRITICAL") return "critical";
  if (s === "HIGH") return "high";
  if (s === "MEDIUM") return "medium";
  if (s === "LOW") return "low";
  return "info";
}

export const trivyAdapter: PentestToolAdapter = {
  id: "trivy",
  name: "Trivy Dependency & Container Adapter",
  version: "1.0.0-passive",
  category: "تحليل ثغرات الحاويات والاعتماديات (SCA)",
  acceptedFormats: "Trivy JSON / TXT Table",
  safetyNote:
    "وضع تحليل تقارير Trivy المستوردة فقط: يطبع CVE وبيانات الحزم والإصدارات المُرقّعة دون تشغيل فحص حاويات حي في المتصفح.",
  sampleReport: `{"Results":[{"Target":"package-lock.json (npm)","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-45296","PkgName":"path-to-regexp","InstalledVersion":"6.2.1","FixedVersion":"6.3.0","Severity":"HIGH","Title":"Backtracking regex DoS in path-to-regexp","CweIDs":["CWE-1333"]}]},{"Target":"alpine:3.19 (alpine)","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-5535","PkgName":"openssl","InstalledVersion":"3.1.4-r5","FixedVersion":"3.1.6-r0","Severity":"MEDIUM","Title":"OpenSSL SSL_select_next_proto buffer overread"}]}]}`,
  parseReport(rawInput, defaultTarget) {
    const findings: ReturnType<PentestToolAdapter["parseReport"]>["findings"] = [];

    try {
      const parsed = JSON.parse(rawInput) as { Results?: TrivyResultBlock[] };
      if (Array.isArray(parsed.Results)) {
        for (const block of parsed.Results) {
          const targetName = block.Target ?? defaultTarget;
          for (const v of block.Vulnerabilities ?? []) {
            if (findings.length >= 80) break;
            const cve = v.VulnerabilityID ?? "TRIVY-ITEM";
            const pkg = v.PkgName ?? "unknown-pkg";
            const inst = v.InstalledVersion ?? "?";
            const fix = v.FixedVersion ?? "غير متوفر بعد";
            findings.push({
              adapterId: "trivy",
              adapterVersion: trivyAdapter.version,
              title: `${cve} في الحزمة ${pkg} (${inst})`,
              target: `${targetName} · ${pkg}@${inst}`,
              severity: mapTrivySeverity(v.Severity),
              cve: cve.startsWith("CVE-") ? cve : undefined,
              cwe: v.CweIDs?.[0] ?? "CWE-1104",
              templateId: pkg,
              summary: v.Title ?? v.Description ?? `ثغرة اعتمادية معروفة في ${pkg} (${inst}).`,
              evidenceSnippet: `target=${targetName} pkg=${pkg} installed=${inst} fixed=${fix}`,
              remediation: v.FixedVersion
                ? `حدّث الحزمة ${pkg} من الإصدار ${inst} إلى ${v.FixedVersion} وأعد بناء الصورة/الحزمة.`
                : `تحقق من استغلالية المسار في الكود وقيّد التعرض أو استبدل الحزمة ${pkg}.`,
              redactedItems: 0,
            });
          }
        }
      }
    } catch {
      for (const rawLine of rawInput.split(/\r?\n/)) {
        const line = rawLine.trim();
        const cveMatch = line.match(/(CVE-\d{4}-\d{4,})/i);
        const sevMatch = line.match(/\b(CRITICAL|HIGH|MEDIUM|LOW)\b/i);
        if (cveMatch && findings.length < 80) {
          findings.push({
            adapterId: "trivy",
            adapterVersion: trivyAdapter.version,
            title: `ثغرة اعتمادية: ${cveMatch[1].toUpperCase()}`,
            target: defaultTarget,
            severity: mapTrivySeverity(sevMatch?.[1]),
            cve: cveMatch[1].toUpperCase(),
            cwe: "CWE-1104",
            summary: line.slice(0, 220),
            evidenceSnippet: line.slice(0, 180),
            remediation: "طابق رقم الإصدار الفعلي وحدّث الحزمة وفق نشرة Trivy.",
            redactedItems: 0,
          });
        }
      }
    }

    return {
      findings,
      redactedSecretsCount: 0,
      parserSummary: `طُبّعت ${findings.length} ثغرة حزم/حاويات من تقرير Trivy.`,
    };
  },
};
