import type { AssetNode, ExplorationNode, HttpEvidence } from "../types/artex";
import type { CodeReviewRecord, NmapHostRecord } from "../types/conquer";
import type { PentestFinding } from "../types/pentest";
import { buildFindingCanonicalKey } from "./unifiedFindings";

export type TimelineEventKind =
  | "asset"
  | "exploration"
  | "http_evidence"
  | "pentest_finding"
  | "code_review"
  | "nmap_host";

export interface AssetTimelineEvent {
  id: string;
  kind: TimelineEventKind;
  title: string;
  detail: string;
  severity?: string;
  ref?: string;
  timestamp: string;
}

export interface ScanSnapshotRecord {
  id: string;
  label: string;
  createdAt: string;
  riskScore: number;
  findings: PentestFinding[];
}

export interface SnapshotDiffSummary {
  baselineLabel: string;
  currentLabel: string;
  riskDelta: number;
  newFindings: PentestFinding[];
  persistentFindings: PentestFinding[];
  resolvedFindings: PentestFinding[];
}

export type BugBountyFormat = "hackerone" | "bugcrowd" | "intigriti" | "executive_html";

const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 10,
  high: 7,
  medium: 4,
  low: 1.5,
  info: 0.3,
};

export function computeRiskScore(findings: Array<{ severity: string }>): number {
  const raw = findings.reduce(
    (sum, f) => sum + (SEVERITY_WEIGHT[f.severity.toLowerCase()] ?? 0.3),
    0
  );
  return Math.round(raw * 10) / 10;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function matchesAsset(candidate: string | undefined, asset: AssetNode): boolean {
  if (!candidate) return false;
  const needle = asset.value.toLowerCase().replace(/^https?:\/\//, "").split("/")[0] ?? "";
  if (!needle) return false;
  return candidate.toLowerCase().includes(needle);
}

export function buildAssetTimeline(input: {
  asset: AssetNode;
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  pentestFindings: PentestFinding[];
  codeReviews: CodeReviewRecord[];
  nmapHosts: NmapHostRecord[];
}): AssetTimelineEvent[] {
  const { asset } = input;
  const events: AssetTimelineEvent[] = [];

  events.push({
    id: `tl-asset-${asset.id}`,
    kind: "asset",
    title: `تسجيل الأصل: ${asset.value}`,
    detail: asset.metadata || (asset.inScope ? "داخل النطاق المصرّح به" : "مستبعد من النطاق"),
    severity: asset.inScope ? "info" : "high",
    ref: asset.type,
    timestamp: asset.createdAt,
  });

  for (const exp of input.explorations) {
    if (exp.anchorAssetId === asset.id || matchesAsset(exp.title, asset)) {
      events.push({
        id: `tl-exp-${exp.id}`,
        kind: "exploration",
        title: `نية استكشاف: ${exp.title}`,
        detail: `${exp.rationale} (الحالة: ${exp.status})`,
        severity: exp.riskLevel,
        ref: exp.modelTier,
        timestamp: exp.createdAt,
      });
    }
  }

  for (const ev of input.evidences) {
    if (ev.assetId === asset.id || matchesAsset(ev.title, asset) || matchesAsset(ev.rawRequest, asset)) {
      events.push({
        id: `tl-ev-${ev.id}`,
        kind: "http_evidence",
        title: `دليل HTTP/HAR: ${ev.title}`,
        detail: ev.analysisSummary,
        severity: ev.severity,
        ref: ev.analyzedByModel,
        timestamp: ev.createdAt,
      });
    }
  }

  for (const f of input.pentestFindings) {
    if (matchesAsset(f.target, asset) || matchesAsset(f.title, asset)) {
      events.push({
        id: `tl-pf-${f.id}`,
        kind: "pentest_finding",
        title: f.title,
        detail: f.summary,
        severity: f.severity,
        ref: [f.adapterId, f.cve ?? f.cwe ?? f.templateId].filter(Boolean).join(" · "),
        timestamp: f.ingestedAt,
      });
    }
  }

  for (const cr of input.codeReviews) {
    if (matchesAsset(cr.title, asset) || matchesAsset(cr.summary, asset)) {
      events.push({
        id: `tl-cr-${cr.id}`,
        kind: "code_review",
        title: `مراجعة كود: ${cr.title}`,
        detail: cr.summary,
        severity: cr.findings.length > 0 ? "medium" : "info",
        ref: cr.language,
        timestamp: cr.createdAt,
      });
    }
  }

  for (const host of input.nmapHosts) {
    if (matchesAsset(host.ip, asset) || matchesAsset(host.hostname, asset)) {
      events.push({
        id: `tl-nm-${host.id || host.ip}`,
        kind: "nmap_host",
        title: `مضيف Nmap: ${host.ip}${host.hostname ? ` (${host.hostname})` : ""}`,
        detail: `${host.ports.length} منفذ مفتوح: ${host.ports.slice(0, 6).map((p) => `${p.port}/${p.service}`).join("، ")}`,
        severity: host.highestRisk,
        ref: "nmap",
        timestamp: asset.createdAt,
      });
    }
  }

  return events.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}

export function computeSnapshotDiff(
  baseline: ScanSnapshotRecord,
  current: ScanSnapshotRecord
): SnapshotDiffSummary {
  const keyOf = (f: PentestFinding) =>
    f.fingerprintSha256 ?? buildFindingCanonicalKey(f);

  const baseMap = new Map<string, PentestFinding>();
  for (const f of baseline.findings) baseMap.set(keyOf(f), f);

  const currMap = new Map<string, PentestFinding>();
  for (const f of current.findings) currMap.set(keyOf(f), f);

  const newFindings: PentestFinding[] = [];
  const persistentFindings: PentestFinding[] = [];
  const resolvedFindings: PentestFinding[] = [];

  for (const [k, f] of currMap.entries()) {
    if (baseMap.has(k)) persistentFindings.push(f);
    else newFindings.push(f);
  }
  for (const [k, f] of baseMap.entries()) {
    if (!currMap.has(k)) resolvedFindings.push(f);
  }

  return {
    baselineLabel: baseline.label,
    currentLabel: current.label,
    riskDelta: Math.round((current.riskScore - baseline.riskScore) * 10) / 10,
    newFindings,
    persistentFindings,
    resolvedFindings,
  };
}

export function buildBugBountySubmissionTemplate(
  format: BugBountyFormat,
  finding: {
    title: string;
    target: string;
    severity: string;
    cwe?: string;
    cve?: string;
    adapterId?: string;
    summary: string;
    evidenceSnippet: string;
    remediation: string;
    fingerprintSha256?: string;
  }
): string {
  const ref = [finding.cve, finding.cwe].filter(Boolean).join(" / ") || "Not mapped";
  const sha = finding.fingerprintSha256 ? finding.fingerprintSha256.slice(0, 16) : "manual";

  if (format === "hackerone") {
    return [
      `## Summary`,
      `${finding.summary}`,
      ``,
      `- **Asset:** \`${finding.target}\``,
      `- **Severity:** \`${finding.severity.toUpperCase()}\``,
      `- **Weakness / Ref:** \`${ref}\``,
      `- **SHA-256 Evidence ID:** \`${sha}\``,
      ``,
      `## Supporting Material / Sanitized Evidence`,
      `\`\`\``,
      `${finding.evidenceSnippet || "(Attach sanitized HTTP request/response or report excerpt)"}`,
      `\`\`\``,
      ``,
      `## Remediation`,
      `${finding.remediation}`,
      ``,
      `## Impact`,
      `Verified within authorized scope. Please confirm context and apply remediation.`,
    ].join("\n");
  }

  if (format === "bugcrowd") {
    return [
      `# ${finding.title}`,
      `**Target:** ${finding.target}  |  **Priority:** ${finding.severity.toUpperCase()}  |  **Classification:** ${ref}`,
      ``,
      `### Description`,
      finding.summary,
      ``,
      `### Proof of Finding (Sanitized / Non-Destructive)`,
      `\`\`\`text`,
      finding.evidenceSnippet || "(Paste redacted verification snippet)",
      `\`\`\``,
      ``,
      `### Recommended Fix`,
      finding.remediation,
      ``,
      `### Traceability`,
      `Source: \`${finding.adapterId ?? "manual"}\` · Fingerprint: \`${sha}\``,
    ].join("\n");
  }

  if (format === "intigriti") {
    return [
      `### Title`,
      finding.title,
      ``,
      `### Affected Endpoint / Asset`,
      `\`${finding.target}\``,
      ``,
      `### Weakness & Severity`,
      `${ref} — **${finding.severity.toUpperCase()}**`,
      ``,
      `### Description & Sanitized Evidence`,
      finding.summary,
      ``,
      `> ${finding.evidenceSnippet || "Sanitized evidence attached."}`,
      ``,
      `### Remediation Advice`,
      finding.remediation,
      ``,
      `### Report Fingerprint`,
      `\`${sha}\``,
    ].join("\n");
  }

  // executive_html (strictly XSS-escaped printable Arabic/English report)
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(finding.title)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 820px; margin: 32px auto; padding: 0 20px; line-height: 1.7; }
  h1 { border-bottom: 2px solid #dc2626; padding-bottom: 8px; font-size: 20px; }
  .meta { font-size: 13px; color: #475569; margin-bottom: 20px; }
  h2 { font-size: 15px; color: #0e7490; margin-top: 22px; }
  pre { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 12px; border-radius: 6px; direction: ltr; text-align: left; overflow-x: auto; font-size: 12px; }
</style>
</head>
<body>
  <h1>${escapeHtml(finding.title)}</h1>
  <div class="meta">الأصل: <strong>${escapeHtml(finding.target)}</strong> · الخطورة: <strong>${escapeHtml(finding.severity.toUpperCase())}</strong> · المرجع: <strong>${escapeHtml(ref)}</strong> · البصمة: <code>${escapeHtml(sha)}</code></div>
  <h2>الوصف والملخص</h2>
  <p>${escapeHtml(finding.summary)}</p>
  <h2>الدليل المنقّى (بدون أسرار أو حمولات هجومية)</h2>
  <pre>${escapeHtml(finding.evidenceSnippet || "لا يوجد مقتطف إضافي.")}</pre>
  <h2>التوصية وخطة الإصلاح</h2>
  <p>${escapeHtml(finding.remediation)}</p>
  <hr />
  <p style="font-size:12px;color:#64748b;">CYBER CONQUER 4 — MOSTAFA CONTROL (MOSTOFAJR7) · يتطلب تحققاً بشرياً قبل الإرسال الخارجي.</p>
</body>
</html>`;
}

export function buildUnifiedExecutiveReport(input: {
  engagementName: string;
  assets: AssetNode[];
  pentestFindings: PentestFinding[];
  codeReviews: CodeReviewRecord[];
  nmapHosts: NmapHostRecord[];
  latestDiff?: SnapshotDiffSummary | null;
}): { html: string; markdown: string; riskScore: number } {
  const codeFindingsCount = input.codeReviews.reduce((s, r) => s + r.findings.length, 0);
  const combinedForScore = [
    ...input.pentestFindings.map((f) => ({ severity: f.severity })),
    ...input.codeReviews.flatMap((r) => r.findings.map((cf) => ({ severity: cf.severity }))),
  ];
  const riskScore = computeRiskScore(combinedForScore);
  const generatedAt = new Date().toISOString();

  const mdLines: string[] = [
    `# التقرير التنفيذي الموحد — CYBER CONQUER 4`,
    `- **المهمة / التقييم:** ${input.engagementName}`,
    `- **المؤسس:** MOSTOFAJR7 (Mostafa Mohamed)`,
    `- **تاريخ التوليد:** ${generatedAt}`,
    `- **مؤشر المخاطر التراكمي:** ${riskScore}`,
    `- **الأصول:** ${input.assets.length} · **مضيفو Nmap:** ${input.nmapHosts.length} · **نتائج الفحص:** ${input.pentestFindings.length} · **ملاحظات الكود:** ${codeFindingsCount}`,
    "",
    `## 1. ملخص النطاق والأصول`,
    ...input.assets.slice(0, 25).map(
      (a) => `- \`${a.value}\` (${a.type}) — ${a.inScope ? "داخل النطاق" : "خارج النطاق"}`
    ),
    "",
    `## 2. نتائج أدوات الفحص والتدقيق السلبية (${input.pentestFindings.length})`,
    ...(input.pentestFindings.length === 0
      ? ["_لا توجد نتائج مسجلة بعد._"]
      : input.pentestFindings.slice(0, 40).map(
          (f, i) =>
            `### 2.${i + 1} [${f.severity.toUpperCase()}] ${f.title}\n- الهدف: \`${f.target}\` · المحوّل: \`${f.adapterId}\` · المرجع: \`${f.cve ?? f.cwe ?? "N/A"}\`\n- الملخص: ${f.summary}\n- المعالجة: ${f.remediation}`
        )),
    "",
    `## 3. نتائج مراجعة الكود الأمنية (${codeFindingsCount})`,
    ...(input.codeReviews.length === 0
      ? ["_لا توجد مراجعات كود محفوظة._"]
      : input.codeReviews.slice(0, 15).map((r) => {
          const items = r.findings
            .slice(0, 10)
            .map((cf) => `  - سطر ${cf.line} [${cf.severity.toUpperCase()} · ${cf.cweId}]: ${cf.issue} — ${cf.remediation}`)
            .join("\n");
          return `- **${r.title}** (${r.language} · ${r.modelUsed})\n${items || "  - لا توجد ملاحظات حرجة."}`;
        })),
  ];

  if (input.latestDiff) {
    mdLines.push(
      "",
      `## 4. تغيّر المخاطر (Snapshot Diff)`,
      `- ${input.latestDiff.baselineLabel} -> ${input.latestDiff.currentLabel}: جديد (${input.latestDiff.newFindings.length}) · مستمر (${input.latestDiff.persistentFindings.length}) · مُعالج (${input.latestDiff.resolvedFindings.length}) · تغيّر الخطورة (${input.latestDiff.riskDelta})`
    );
  }

  const pentestRows = input.pentestFindings
    .slice(0, 40)
    .map(
      (f) => `<tr>
  <td>${escapeHtml(f.severity.toUpperCase())}</td>
  <td>${escapeHtml(f.title)}</td>
  <td><code>${escapeHtml(f.target)}</code></td>
  <td>${escapeHtml(f.adapterId)}</td>
  <td>${escapeHtml(f.cve ?? f.cwe ?? "N/A")}</td>
  <td>${escapeHtml(f.remediation)}</td>
</tr>`
    )
    .join("");

  const codeRows = input.codeReviews
    .flatMap((r) =>
      r.findings.map((cf) => ({
        reviewTitle: r.title,
        lang: r.language,
        ...cf,
      }))
    )
    .slice(0, 40)
    .map(
      (cf) => `<tr>
  <td>${escapeHtml(cf.severity.toUpperCase())}</td>
  <td>${escapeHtml(cf.reviewTitle)} (${escapeHtml(cf.lang)}:${cf.line})</td>
  <td>${escapeHtml(cf.cweId || "N/A")}</td>
  <td>${escapeHtml(cf.issue)}</td>
  <td>${escapeHtml(cf.remediation)}</td>
</tr>`
    )
    .join("");

  const html = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<title>التقرير التنفيذي الموحد — ${escapeHtml(input.engagementName)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 980px; margin: 32px auto; padding: 0 24px; line-height: 1.65; }
  h1 { border-bottom: 2px solid #dc2626; padding-bottom: 10px; font-size: 22px; }
  h2 { color: #0e7490; font-size: 16px; margin-top: 26px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 18px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .kpi-num { font-size: 20px; font-weight: 700; color: #0f172a; }
  .kpi-lbl { font-size: 12px; color: #475569; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 9px; text-align: right; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 700; }
  code { font-family: ui-monospace, monospace; font-size: 11px; }
</style>
</head>
<body>
  <h1>التقرير التنفيذي الموحد — CYBER CONQUER 4 (MOSTAFA CONTROL)</h1>
  <div>التقييم: <strong>${escapeHtml(input.engagementName)}</strong> · التاريخ: <code>${escapeHtml(generatedAt)}</code> · المؤسس: <strong>MOSTOFAJR7</strong></div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-num">${riskScore}</div><div class="kpi-lbl">مؤشر المخاطر</div></div>
    <div class="kpi"><div class="kpi-num">${input.assets.length}</div><div class="kpi-lbl">الأصول المسجلة</div></div>
    <div class="kpi"><div class="kpi-num">${input.pentestFindings.length}</div><div class="kpi-lbl">ملاحظات الفحص</div></div>
    <div class="kpi"><div class="kpi-num">${codeFindingsCount}</div><div class="kpi-lbl">ملاحظات الكود (SAST)</div></div>
  </div>
  <h2>نتائج الفحص وتطبيع المحوّلات</h2>
  ${
    pentestRows
      ? `<table><thead><tr><th>الخطورة</th><th>الملاحظة</th><th>الأصل</th><th>المحوّل</th><th>المرجع</th><th>التوصية</th></tr></thead><tbody>${pentestRows}</tbody></table>`
      : `<p>لا توجد ملاحظات فحص مسجلة حالياً.</p>`
  }
  <h2>نتائج مراجعة الكود المصدري</h2>
  ${
    codeRows
      ? `<table><thead><tr><th>الخطورة</th><th>الملف والسطر</th><th>CWE</th><th>الوصف</th><th>المعالجة</th></tr></thead><tbody>${codeRows}</tbody></table>`
      : `<p>لا توجد مراجعات كود محفوظة حالياً.</p>`
  }
  <hr />
  <p style="font-size:12px;color:#64748b;">تم إنشاء التقرير بواسطة CYBER CONQUER 4 — يتطلب تحققاً بشرياً قبل الاعتماد أو الإرسال الخارجي.</p>
</body>
</html>`;

  return { html, markdown: mdLines.join("\n"), riskScore };
}
