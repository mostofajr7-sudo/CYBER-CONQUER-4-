import type { PentestAdapterId, PentestFinding } from "../types/pentest";
import { PENTEST_ADAPTER_REGISTRY } from "../adapters/registry";
import {
  buildFindingCanonicalKey,
  computeSha256HexBrowser,
} from "./unifiedFindings";

export type AutoDetectedTool = PentestAdapterId | "nmap" | "unknown";

export interface BulkImportFileResult {
  fileName: string;
  detectedTool: AutoDetectedTool;
  findings: PentestFinding[];
  discoveredServices: Array<{
    host: string;
    port: string;
    protocol: string;
    service: string;
    version: string;
  }>;
  redactedCount: number;
  summary: string;
}

export interface ScanDiffResult {
  newFindings: PentestFinding[];
  persistentFindings: PentestFinding[];
  resolvedFindings: PentestFinding[];
}

export function detectReportToolClient(fileName: string, content: string): AutoDetectedTool {
  const lower = fileName.toLowerCase();
  const sample = content.slice(0, 4000);
  if (lower.includes("nmap") || /<nmaprun[\s>]/i.test(sample) || /Nmap scan report for/i.test(sample)) {
    return "nmap";
  }
  if (lower.includes("semgrep") || (/"results"\s*:\s*\[/i.test(sample) && /"check_id"\s*:/i.test(sample))) {
    return "semgrep";
  }
  if (lower.includes("trivy") || (/"Results"\s*:\s*\[/i.test(sample) && /"VulnerabilityID"\s*:/i.test(sample))) {
    return "trivy";
  }
  if (lower.includes("nikto") || /-\s*Nikto\s+v\d/i.test(sample) || /"OSVDB"/i.test(sample)) {
    return "nikto";
  }
  if (
    lower.includes("nuclei") ||
    /"template-id"\s*:/i.test(sample) ||
    /^\[[^\]]+\]\s+\[(?:http|dns|ssl|network|tcp|file)\]\s+\[(?:critical|high|medium|low|info)\]/im.test(sample)
  ) {
    return "nuclei";
  }
  if (lower.includes("ffuf") || (/"results"\s*:\s*\[/i.test(sample) && /"status"\s*:\s*\d{3}/i.test(sample))) {
    return "ffuf";
  }
  if (lower.includes("sqlmap") || /Parameter:\s+\S+\s+\((?:GET|POST|COOKIE|HEADER)\)/i.test(sample) || /boolean-based blind/i.test(sample)) {
    return "sqlmap";
  }
  if (lower.includes("hydra") || /\[\d+\]\[(ssh|ftp|http|rdp|smb|mysql|postgres)\]/i.test(sample)) {
    return "hydra";
  }
  if (lower.includes("msf") || lower.includes("metasploit") || /^\[\+\]\s+\d{1,3}(?:\.\d{1,3}){3}/m.test(sample) || /auxiliary\//i.test(sample)) {
    return "metasploit";
  }
  return "unknown";
}

function parseNmapLightweight(content: string, defaultTarget: string): {
  services: BulkImportFileResult["discoveredServices"];
  findings: PentestFinding[];
} {
  const services: BulkImportFileResult["discoveredServices"] = [];
  const findings: PentestFinding[] = [];
  const now = new Date().toISOString();

  // XML format (<address addr="..."> + <port protocol="..." portid="..."><state state="open"/><service name="..." product="..." version="..."/>)
  if (/<nmaprun/i.test(content)) {
    const hostBlocks = content.split(/<host[\s>]/i).slice(1);
    for (const block of hostBlocks) {
      const addrMatch = block.match(/<address\s+[^>]*addr="([^"]+)"/i);
      const host = addrMatch?.[1] ?? defaultTarget;
      const portMatches = block.matchAll(
        /<port\s+protocol="([^"]+)"\s+portid="(\d+)"[^>]*>[\s\S]*?<state\s+state="open"[\s\S]*?(?:<service\s+([^>]*)\/?>)?/gi
      );
      for (const m of portMatches) {
        const protocol = m[1] ?? "tcp";
        const port = m[2] ?? "0";
        const svcAttrs = m[3] ?? "";
        const name = svcAttrs.match(/name="([^"]+)"/i)?.[1] ?? "unknown";
        const product = svcAttrs.match(/product="([^"]+)"/i)?.[1] ?? "";
        const version = [product, svcAttrs.match(/version="([^"]+)"/i)?.[1] ?? ""].filter(Boolean).join(" ").trim();
        services.push({ host, port, protocol, service: name, version: version || "-" });
      }
    }
  } else {
    // Normal text format: Nmap scan report for <host> + 22/tcp open ssh OpenSSH 9.6
    let currentHost = defaultTarget;
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      const hostLine = line.match(/^Nmap scan report for\s+(\S+)/i);
      if (hostLine) {
        currentHost = hostLine[1] ?? defaultTarget;
        continue;
      }
      const portLine = line.match(/^(\d+)\/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/i);
      if (portLine) {
        services.push({
          host: currentHost,
          port: portLine[1] ?? "0",
          protocol: portLine[2] ?? "tcp",
          service: portLine[3] ?? "unknown",
          version: (portLine[4] ?? "").trim() || "-",
        });
      }
    }
  }

  for (const svc of services.slice(0, 60)) {
    const isLegacyOrRisky = /^(telnet|ftp|rsh|smb|microsoft-ds|rdp|redis|mongodb)$/i.test(svc.service);
    findings.push({
      id: `nmap-${svc.host}-${svc.port}-${Math.random().toString(36).slice(2, 7)}`,
      assessmentId: "ops-console",
      adapterId: "metasploit", // mapped under passive service inventory tag
      adapterVersion: "nmap-passive-1.0",
      title: `خدمة مكشوفة: ${svc.service} (${svc.port}/${svc.protocol})`,
      target: `${svc.host}:${svc.port}`,
      severity: isLegacyOrRisky ? "medium" : "info",
      cwe: isLegacyOrRisky ? "CWE-200" : undefined,
      summary: `رُصد المنفذ ${svc.port}/${svc.protocol} مفتوحاً بخدمة ${svc.service}${svc.version !== "-" ? ` (${svc.version})` : ""}.`,
      evidenceSnippet: `host=${svc.host} port=${svc.port}/${svc.protocol} service=${svc.service} version=${svc.version}`,
      remediation: isLegacyOrRisky
        ? "تأكد من ضرورة تعرض الخدمة على الشبكة، وطبّق جدار الحماية أو التشفير وأحدث التحديثات الأمنية."
        : "راجع قائمة الأصول للتأكد أن الخدمة مصرح بتعريضها ومحدّثة لأحدث إصدار مدعوم.",
      redactedItems: 0,
      validationStatus: "pending",
      reviewerNote: "وارد من ملف Nmap (تحليل سلبي).",
      ingestedAt: now,
    });
  }

  return { services, findings };
}

export async function parseBulkReportFile(
  fileName: string,
  content: string,
  defaultTarget: string,
  forcedTool?: AutoDetectedTool
): Promise<BulkImportFileResult> {
  const detectedTool =
    forcedTool && forcedTool !== "unknown"
      ? forcedTool
      : detectReportToolClient(fileName, content);

  const now = new Date().toISOString();

  if (detectedTool === "nmap") {
    const { services, findings } = parseNmapLightweight(content, defaultTarget);
    const stamped = await Promise.all(
      findings.map(async (f) => ({
        ...f,
        fingerprintSha256: await computeSha256HexBrowser(buildFindingCanonicalKey(f)),
      }))
    );
    return {
      fileName,
      detectedTool,
      findings: stamped,
      discoveredServices: services,
      redactedCount: 0,
      summary: `تم تحليل ملف Nmap واستخراج ${services.length} خدمة مفتوحة.`,
    };
  }

  if (detectedTool !== "unknown") {
    const adapter = PENTEST_ADAPTER_REGISTRY[detectedTool];
    const parsed = adapter.parseReport(content, defaultTarget);
    const findings: PentestFinding[] = [];
    for (let idx = 0; idx < parsed.findings.length; idx++) {
      const f = parsed.findings[idx];
      const fp = await computeSha256HexBrowser(buildFindingCanonicalKey(f));
      findings.push({
        ...f,
        id: `${detectedTool}-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
        assessmentId: "ops-console",
        fingerprintSha256: fp,
        validationStatus: "pending",
        reviewerNote: `وارد من ${fileName} (محوّل ${detectedTool}).`,
        ingestedAt: now,
      });
    }
    return {
      fileName,
      detectedTool,
      findings,
      discoveredServices: [],
      redactedCount: parsed.redactedSecretsCount,
      summary: parsed.parserSummary,
    };
  }

  return {
    fileName,
    detectedTool: "unknown",
    findings: [],
    discoveredServices: [],
    redactedCount: 0,
    summary: "تعذّر التعرف التلقائي على تنسيق الملف (يدعم: Nmap, Nuclei, Semgrep, Trivy, Nikto, FFUF, SQLmap, Hydra, Metasploit).",
  };
}

export function computeScanDiff(
  current: PentestFinding[],
  baseline: PentestFinding[]
): ScanDiffResult {
  const keyOf = (f: PentestFinding) =>
    f.fingerprintSha256 ?? buildFindingCanonicalKey(f);

  const baselineMap = new Map<string, PentestFinding>();
  for (const item of baseline) baselineMap.set(keyOf(item), item);

  const currentMap = new Map<string, PentestFinding>();
  for (const item of current) currentMap.set(keyOf(item), item);

  const newFindings: PentestFinding[] = [];
  const persistentFindings: PentestFinding[] = [];
  const resolvedFindings: PentestFinding[] = [];

  for (const [k, f] of currentMap.entries()) {
    if (baselineMap.has(k)) persistentFindings.push(f);
    else newFindings.push(f);
  }
  for (const [k, f] of baselineMap.entries()) {
    if (!currentMap.has(k)) resolvedFindings.push(f);
  }

  return { newFindings, persistentFindings, resolvedFindings };
}

export function buildBugBountyMarkdownReport(input: {
  targetScope: string;
  findings: PentestFinding[];
  diff: ScanDiffResult | null;
  agentNotes: {
    reconSummary: string;
    triageSummary: string;
    locatorSummary: string;
  };
}): string {
  const lines: string[] = [
    `# CYBER CONQUER 4 — Bug Bounty & Authorized Security Report`,
    `- **Platform:** CYBER CONQUER 4 — MOSTAFA CONTROL (MOSTOFAJR7)`,
    `- **Authorized Scope:** \`${input.targetScope}\``,
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Total Deduplicated Findings (SHA-256):** ${input.findings.length}`,
    "",
    `## 1. Executive Summary (3-Agent Defensive Analysis)`,
    `- **Recon Agent:** ${input.agentNotes.reconSummary}`,
    `- **Triage Agent:** ${input.agentNotes.triageSummary}`,
    `- **Locator & Reporter Agent:** ${input.agentNotes.locatorSummary}`,
    "",
  ];

  if (input.diff) {
    lines.push(
      `## 2. Scan Diff & Retest Tracking`,
      `- **New Findings:** ${input.diff.newFindings.length}`,
      `- **Persistent Findings:** ${input.diff.persistentFindings.length}`,
      `- **Resolved / Retested:** ${input.diff.resolvedFindings.length}`,
      ""
    );
  }

  lines.push(`## 3. Detailed Findings (Ready for Human Verification & Submission)`);
  if (input.findings.length === 0) {
    lines.push(`_No findings imported in this run._`);
  } else {
    input.findings.forEach((f, idx) => {
      const ref = [f.cve, f.cwe, f.templateId].filter(Boolean).join(" / ") || "N/A";
      lines.push(
        `### 3.${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`,
        `- **Affected Asset / Location:** \`${f.target}\``,
        `- **Source Adapter:** \`${f.adapterId}\``,
        `- **Classification:** \`${ref}\``,
        `- **SHA-256 Fingerprint:** \`${f.fingerprintSha256 ?? "n/a"}\``,
        `- **Validation Status:** \`${f.validationStatus}\``,
        `- **Summary:** ${f.summary}`,
        `- **Sanitized Evidence:** \`${f.evidenceSnippet}\``,
        `- **Remediation:** ${f.remediation}`,
        ""
      );
    });
  }

  lines.push(
    `---`,
    `_Note: All secrets and active payloads are stripped automatically. Every finding requires human verification within written scope authorization before external submission._`
  );
  return lines.join("\n");
}
