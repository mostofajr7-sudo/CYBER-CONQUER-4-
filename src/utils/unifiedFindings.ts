import type { PentestFinding } from "../types/pentest";

/**
 * Computes a deterministic SHA-256 fingerprint for any normalized finding so
 * repeated imports across Nmap, Metasploit, Hydra, SQLmap, FFUF, and Nuclei
 * can be deduplicated reliably without hiding evidence.
 */
export function buildFindingCanonicalKey(input: {
  adapterId: string;
  target: string;
  title: string;
  cwe?: string;
  cve?: string;
  templateId?: string;
}): string {
  return [
    input.adapterId.trim().toLowerCase(),
    input.target.trim().toLowerCase(),
    (input.templateId ?? input.cve ?? input.cwe ?? "no-ref").trim().toLowerCase(),
    input.title.trim().toLowerCase().replace(/\s+/g, " "),
  ].join("|");
}

export async function computeSha256HexBrowser(text: string): Promise<string> {
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle) {
    const encoded = new TextEncoder().encode(text);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", encoded);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  // Lightweight deterministic fallback for constrained environments without Web Crypto
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `fnv32-${(h >>> 0).toString(16).padStart(8, "0")}`;
}

export async function deduplicateFindingsBySha256(
  incoming: PentestFinding[],
  existing: PentestFinding[]
): Promise<{
  uniqueNew: PentestFinding[];
  duplicatesSkipped: number;
}> {
  const seen = new Set<string>();
  for (const item of existing) {
    const fp =
      item.fingerprintSha256 ??
      (await computeSha256HexBrowser(buildFindingCanonicalKey(item)));
    seen.add(fp);
  }

  const uniqueNew: PentestFinding[] = [];
  let duplicatesSkipped = 0;

  for (const item of incoming) {
    const fp =
      item.fingerprintSha256 ??
      (await computeSha256HexBrowser(buildFindingCanonicalKey(item)));
    if (seen.has(fp)) {
      duplicatesSkipped += 1;
      continue;
    }
    seen.add(fp);
    uniqueNew.push({ ...item, fingerprintSha256: fp });
  }

  return { uniqueNew, duplicatesSkipped };
}

export function exportUnifiedFindingsJson(
  findings: PentestFinding[],
  assessmentTitle: string
): string {
  return JSON.stringify(
    {
      schema: "CONQUER_UNIFIED_FINDINGS_V1",
      exportedAt: new Date().toISOString(),
      assessmentTitle,
      totalFindings: findings.length,
      deduplicationKey: "SHA-256(adapterId|target|ref|normalizedTitle)",
      findings,
    },
    null,
    2
  );
}

export function exportUnifiedFindingsMarkdown(
  findings: PentestFinding[],
  assessmentTitle: string
): string {
  const header = [
    `# CYBER CONQUER 4 — Unified Findings Export`,
    `- **Assessment:** ${assessmentTitle}`,
    `- **Exported At:** ${new Date().toISOString()}`,
    `- **Total Findings (Deduplicated):** ${findings.length}`,
    "",
    "| Severity | Adapter | Title | Target | Ref (CWE/CVE/Template) | Status | SHA-256 |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  ];
  const rows = findings.map((f) => {
    const ref = f.cve ?? f.templateId ?? f.cwe ?? "-";
    const sha = f.fingerprintSha256 ? f.fingerprintSha256.slice(0, 12) : "-";
    const safeTitle = f.title.replace(/\|/g, "\\|");
    return `| \`${f.severity.toUpperCase()}\` | \`${f.adapterId}\` | ${safeTitle} | \`${f.target}\` | \`${ref}\` | \`${f.validationStatus}\` | \`${sha}\` |`;
  });
  return [...header, ...rows].join("\n");
}
