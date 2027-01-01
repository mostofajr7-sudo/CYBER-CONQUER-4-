import type {
  AutonomousFinding,
  AutonomousRunRecord,
  AutonomousValidationStatus,
} from "../types/autonomous";

function escapeHtml(raw: string): string {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function validationLabel(status: AutonomousValidationStatus, lang: "ar" | "en"): string {
  const map = {
    confirmed: lang === "ar" ? "مؤكد بدليل بشري" : "Confirmed (Human Verified)",
    potential: lang === "ar" ? "محتمل (قيد التحقق)" : "Potential (Pending Check)",
    ai_hypothesis_pending:
      lang === "ar" ? "استنتاج AI (غير مؤكد)" : "AI Hypothesis (Locked)",
    false_positive: lang === "ar" ? "إيجابية كاذبة" : "False Positive",
  };
  return map[status];
}

function retestLabel(status: AutonomousFinding["retestStatus"], lang: "ar" | "en"): string {
  const map = {
    pending: lang === "ar" ? "بانتظار الإجراء" : "Pending",
    retest_needed: lang === "ar" ? "يحتاج إعادة اختبار" : "Retest Needed",
    remediated: lang === "ar" ? "تمت المعالجة" : "Remediated",
    risk_accepted: lang === "ar" ? "خطر مقبول" : "Risk Accepted",
  };
  return map[status];
}

export function buildMasterReportMarkdown(
  run: AutonomousRunRecord,
  lang: "ar" | "en"
): string {
  const isAr = lang === "ar";
  const confirmed = run.findings.filter((f) => f.validationStatus === "confirmed");
  const potential = run.findings.filter((f) => f.validationStatus === "potential");
  const aiLocked = run.findings.filter((f) => f.validationStatus === "ai_hypothesis_pending");
  const fps = run.findings.filter((f) => f.validationStatus === "false_positive");
  const failedOrSkipped = run.engines.filter(
    (e) => e.status === "failed" || e.status === "skipped" || e.status === "partial"
  );

  const engineTable = run.engines
    .map(
      (e) =>
        `| ${isAr ? e.labelAr : e.label} | \`${e.status.toUpperCase()}\` | ${e.evidenceCount} | ${e.durationMs}ms | ${e.summary}${e.reason ? ` (${e.reason})` : ""} |`
    )
    .join("\n");

  const assetLines =
    run.assetsDiscovered.length === 0
      ? isAr
        ? "_لا توجد أصول مكتشفة._"
        : "_No assets discovered._"
      : run.assetsDiscovered
          .slice(0, 40)
          .map((a) => `- \`${a.value}\` — **${a.kind}** · ${a.source} · ${a.detail}`)
          .join("\n");

  const formatFinding = (f: AutonomousFinding) => `### ${f.title}
- **${isAr ? "الحالة" : "Status"}:** ${validationLabel(f.validationStatus, lang)} · **${isAr ? "الخطورة" : "Severity"}:** \`${f.severity.toUpperCase()}\`
- **${isAr ? "الهدف" : "Target"}:** \`${f.target}\` · **${isAr ? "المصادر" : "Sources"}:** \`${f.mergedSources.join(", ")}\`
- **${isAr ? "المعايير" : "Standards"}:** CWE=\`${f.cwe ?? "N/A"}\` · CVE=\`${f.cve ?? "N/A"}\` · CVSS=\`${f.cvss ?? "N/A"}\` · MITRE=\`${f.mitre ?? "N/A"}\`
- **${isAr ? "الدليل" : "Evidence"} (\`SHA-256: ${f.sha256.slice(0, 12)}...\`):** ${f.evidence}
- **${isAr ? "التوقيت" : "Timestamp"}:** \`${f.timestamp}\`
- **${isAr ? "الإصلاح المقترح" : "Remediation"}:** ${f.remediation}${f.reviewerNote ? `\n- **${isAr ? "ملاحظة المراجع" : "Reviewer Note"}:** ${f.reviewerNote}` : ""}`;

  const findingsBlock =
    [...confirmed, ...potential].length === 0
      ? isAr
        ? "_لا توجد نتائج مؤكدة أو محتملة حالياً._"
        : "_No confirmed or potential findings at this time._"
      : [...confirmed, ...potential].map(formatFinding).join("\n\n");

  const unconfirmedBlock =
    [...aiLocked, ...fps].length === 0
      ? isAr
        ? "_لا توجد إنذارات كاذبة أو استنتاجات غير مؤكدة._"
        : "_No false positives or unconfirmed AI hypotheses._"
      : [...aiLocked, ...fps].map(formatFinding).join("\n\n");

  const crossBlock =
    run.crossEngineLinks.length === 0
      ? isAr
        ? "_لا توجد روابط Cross-Engine Intelligence في هذه المهمة._"
        : "_No Cross-Engine Intelligence links recorded._"
      : run.crossEngineLinks
          .map(
            (l) =>
              `- **${l.title}** (\`${l.engines.join(" ↔ ")}\` · \`${l.knowledgeRef}\`): ${l.relationSummary}\n  > _${l.disclaimer}_`
          )
          .join("\n");

  const mappingRows = run.findings
    .map(
      (f) =>
        `| ${f.title.slice(0, 50)} | \`${f.mitre ?? "-"}\` | \`${f.cwe ?? "-"}\` | \`${f.cve ?? "-"}\` | \`${f.cvss ?? "-"}\` |`
    )
    .join("\n");

  const remediationLines = run.findings
    .filter((f) => f.validationStatus !== "false_positive")
    .map(
      (f, i) =>
        `${i + 1}. **[${f.severity.toUpperCase()}]** ${f.title} — ${f.remediation}`
    )
    .join("\n");

  const retestRows = run.findings
    .map(
      (f) =>
        `| ${f.title.slice(0, 50)} | ${validationLabel(f.validationStatus, lang)} | ${retestLabel(f.retestStatus, lang)} | ${f.reviewerNote || "-"} |`
    )
    .join("\n");

  if (isAr) {
    return `# CONQUER MASTER REPORT — التقرير الأمني الموحد

- **اسم المهمة:** ${run.title}
- **الهدف:** \`${run.target}\`
- **مرجع التصريح:** \`${run.authorizationRef}\`
- **قرار بوابة النطاق المستقلة:** \`${run.scopeDecision.toUpperCase()}\` — ${run.scopeReason}
- **الفحص الخارجي السلبي:** ${run.externalCheckApproved ? "تم بموافقة بشرية صريحة" : "لم يُطلب / متخطى"}
- **توقيت الإنشاء:** \`${run.completedAt}\`

## 1. Executive Summary — الملخص التنفيذي
يقدّم هذا التقرير خلاصة موحدة لتشغيل **${run.engines.length} محركات أمنية متوازية** ضمن منصة **CYBER CONQUER 4 × ARTEX**. بلغ إجمالي النتائج المدمجة بعد إزالة التكرار **${run.findings.length}** نتيجة: **${confirmed.length} مؤكدة بدليل بشري**، **${potential.length} محتملة**، **${aiLocked.length} فرضيات ذكاء بانتظار المراجعة**، و**${fps.length} إيجابية كاذبة**.
> التزم التقرير بجميع قواعد الحوكمة الخمس: فصل فاحص النطاق عن النماذج وARTEX، ربط كل نتيجة بمصدر ودليل وتوقيت، منع اعتماد استنتاجات AI تلقائياً، وتوثيق أي محرك فاشل أو متخطى بشفافية.

## 2. Scope & Methodology — النطاق والمنهجية وحالة المحركات
| المحرك | الحالة | الأدلة | المدة | التفاصيل / سبب التخطي أو الفشل |
| :--- | :--- | :---: | :---: | :--- |
${engineTable}

${failedOrSkipped.length > 0 ? `> **تنبيه شفافية:** هناك **${failedOrSkipped.length}** محرك بحالة (جزئي / متخطى / فاشل) وهو موضح أعلاه دون إخفاء.` : ""}

## 3. Asset Inventory — جرد الأصول المكتشفة (${run.assetsDiscovered.length})
${assetLines}

## 4. Security Findings — النتائج الأمنية المؤكدة والمحتملة
${findingsBlock}

## 5. Evidence & Cross-Engine Intelligence — الأدلة وروابط الترابط
${crossBlock}

## 6. Risk Prioritization — ترتيب المخاطر
- حرج (Critical): **${run.findings.filter((f) => f.severity === "critical").length}**
- مرتفع (High): **${run.findings.filter((f) => f.severity === "high").length}**
- متوسط (Medium): **${run.findings.filter((f) => f.severity === "medium").length}**
- منخفض (Low): **${run.findings.filter((f) => f.severity === "low").length}**
- معلوماتي (Info): **${run.findings.filter((f) => f.severity === "info").length}**

## 7. MITRE ATT&CK / CWE / CVE / CVSS Mapping
| النتيجة | MITRE | CWE | CVE | CVSS |
| :--- | :---: | :---: | :---: | :---: |
${mappingRows || "| - | - | - | - | - |"}

## 8. False Positives & Unconfirmed — النتائج غير المؤكدة والإنذارات الكاذبة
${unconfirmedBlock}

## 9. Remediation Plan — خطة الإصلاح
${remediationLines || "_لا توجد توصيات معالجة مفتوحة._"}

## 10. Retesting Status — حالة إعادة الاختبار
| النتيجة | التصنيف | حالة إعادة الاختبار | ملاحظة المراجع |
| :--- | :--- | :--- | :--- |
${retestRows || "| - | - | - | - |"}
`;
  }

  return `# CONQUER MASTER REPORT — Final Security Report

- **Assessment:** ${run.title}
- **Target:** \`${run.target}\`
- **Authorization Ref:** \`${run.authorizationRef}\`
- **Independent Scope Gate:** \`${run.scopeDecision.toUpperCase()}\` — ${run.scopeReason}
- **External Passive Check:** ${run.externalCheckApproved ? "Approved by human reviewer" : "Not requested / skipped"}
- **Generated At:** \`${run.completedAt}\`

## 1. Executive Summary
This unified report consolidates **${run.engines.length} parallel security engines** under **CYBER CONQUER 4 × ARTEX**. After deduplication, **${run.findings.length}** findings were recorded: **${confirmed.length} confirmed**, **${potential.length} potential**, **${aiLocked.length} AI hypotheses locked for review**, and **${fps.length} false positives**.

## 2. Scope & Methodology (Engine Transparency Log)
| Engine | Status | Evidence | Duration | Summary / Failure or Skip Reason |
| :--- | :--- | :---: | :---: | :--- |
${engineTable}

${failedOrSkipped.length > 0 ? `> **Transparency Notice:** **${failedOrSkipped.length}** engine(s) ended in partial/skipped/failed state and are explicitly reported above.` : ""}

## 3. Asset Inventory (${run.assetsDiscovered.length})
${assetLines}

## 4. Security Findings (Confirmed & Potential)
${findingsBlock}

## 5. Evidence & Cross-Engine Intelligence
${crossBlock}

## 6. Risk Prioritization
- Critical: **${run.findings.filter((f) => f.severity === "critical").length}**
- High: **${run.findings.filter((f) => f.severity === "high").length}**
- Medium: **${run.findings.filter((f) => f.severity === "medium").length}**
- Low: **${run.findings.filter((f) => f.severity === "low").length}**
- Info: **${run.findings.filter((f) => f.severity === "info").length}**

## 7. MITRE ATT&CK / CWE / CVE / CVSS Mapping
| Finding | MITRE | CWE | CVE | CVSS |
| :--- | :---: | :---: | :---: | :---: |
${mappingRows || "| - | - | - | - | - |"}

## 8. False Positives & Unconfirmed AI Hypotheses
${unconfirmedBlock}

## 9. Remediation Plan
${remediationLines || "_No open remediation actions._"}

## 10. Retesting Status
| Finding | Validation | Retest Status | Reviewer Note |
| :--- | :--- | :--- | :--- |
${retestRows || "| - | - | - | - |"}
`;
}

export function buildMasterReportHtml(
  run: AutonomousRunRecord,
  lang: "ar" | "en"
): string {
  const isAr = lang === "ar";
  const dir = isAr ? "rtl" : "ltr";
  const confirmed = run.findings.filter((f) => f.validationStatus === "confirmed");
  const potential = run.findings.filter((f) => f.validationStatus === "potential");
  const unconfirmed = run.findings.filter(
    (f) =>
      f.validationStatus === "ai_hypothesis_pending" ||
      f.validationStatus === "false_positive"
  );

  const renderFindingRows = (items: AutonomousFinding[]) =>
    items.length === 0
      ? `<p class="muted">${isAr ? "لا توجد عناصر في هذا القسم." : "No entries in this section."}</p>`
      : items
          .map(
            (f) => `
      <div class="finding sev-${escapeHtml(f.severity)}">
        <div class="finding-head">
          <strong>${escapeHtml(f.title)}</strong>
          <span class="sev">${escapeHtml(f.severity.toUpperCase())}</span>
        </div>
        <div class="meta">
          ${escapeHtml(validationLabel(f.validationStatus, lang))} ·
          ${escapeHtml(f.target)} ·
          ${escapeHtml(f.mergedSources.join(", "))} ·
          ${escapeHtml(f.cwe ?? "CWE-N/A")} ·
          ${escapeHtml(f.cve ?? "CVE-N/A")} ·
          MITRE: ${escapeHtml(f.mitre ?? "N/A")} ·
          SHA-256: <code>${escapeHtml(f.sha256.slice(0, 12))}...</code>
        </div>
        <p><b>${isAr ? "الدليل:" : "Evidence:"}</b> ${escapeHtml(f.evidence)}</p>
        <p><b>${isAr ? "الإصلاح:" : "Remediation:"}</b> ${escapeHtml(f.remediation)}</p>
        ${f.reviewerNote ? `<p><b>${isAr ? "ملاحظة المراجع:" : "Reviewer Note:"}</b> ${escapeHtml(f.reviewerNote)}</p>` : ""}
      </div>`
          )
          .join("");

  return `<!DOCTYPE html>
<html lang="${lang}" dir="${dir}">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>CONQUER MASTER REPORT — ${escapeHtml(run.title)}</title>
<style>
  :root { color-scheme: light; }
  body { font-family: system-ui, -apple-system, "Segoe UI", Tahoma, Arial, sans-serif; margin: 0; padding: 32px; background: #f8fafc; color: #0f172a; line-height: 1.65; }
  .sheet { max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 36px; }
  header { border-bottom: 3px solid #dc2626; padding-bottom: 18px; margin-bottom: 24px; }
  .brand { font-size: 12px; letter-spacing: 2px; color: #0284c7; font-weight: 700; text-transform: uppercase; }
  h1 { margin: 6px 0 10px; font-size: 24px; color: #0f172a; }
  h2 { margin-top: 26px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; color: #0f172a; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; font-size: 12px; color: #334155; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 16px 0; }
  .kpi { background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; text-align: center; }
  .kpi b { display: block; font-size: 22px; font-family: monospace; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: ${isAr ? "right" : "left"}; }
  th { background: #0f172a; color: #f8fafc; font-weight: 600; }
  .finding { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 14px; margin: 10px 0; background: #ffffff; }
  .finding-head { display: flex; justify-content: space-between; gap: 10px; align-items: center; }
  .sev { font-family: monospace; font-size: 11px; font-weight: 700; }
  .meta { font-size: 11px; color: #475569; margin: 4px 0 8px; }
  .note { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; border-radius: 8px; padding: 10px 14px; font-size: 12px; margin: 12px 0; }
  .muted { color: #64748b; font-size: 12px; }
  code { font-family: ui-monospace, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
  footer { margin-top: 32px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; text-align: center; }
  @media print {
    body { padding: 0; background: #fff; }
    .sheet { border: none; border-radius: 0; padding: 0; max-width: none; }
    .finding, table, .kpis { break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="sheet">
  <header>
    <div class="brand">CYBER CONQUER 4 × ARTEX — FINAL SECURITY REPORT</div>
    <h1>${escapeHtml(run.title)}</h1>
    <div class="meta-grid">
      <div><b>${isAr ? "الهدف:" : "Target:"}</b> <code>${escapeHtml(run.target)}</code></div>
      <div><b>${isAr ? "مرجع التصريح:" : "Auth Ref:"}</b> <code>${escapeHtml(run.authorizationRef)}</code></div>
      <div><b>${isAr ? "قرار النطاق:" : "Scope Gate:"}</b> <code>${escapeHtml(run.scopeDecision.toUpperCase())}</code></div>
      <div><b>${isAr ? "التوقيت:" : "Timestamp:"}</b> <code>${escapeHtml(run.completedAt)}</code></div>
    </div>
  </header>

  <h2>1. ${isAr ? "الملخص التنفيذي (Executive Summary)" : "Executive Summary"}</h2>
  <div class="kpis">
    <div class="kpi"><b>${confirmed.length}</b><span>${isAr ? "مؤكد بدليل" : "Confirmed"}</span></div>
    <div class="kpi"><b>${potential.length}</b><span>${isAr ? "محتمل" : "Potential"}</span></div>
    <div class="kpi"><b>${unconfirmed.length}</b><span>${isAr ? "غير مؤكد / كاذب" : "Unconfirmed / FP"}</span></div>
    <div class="kpi"><b>${run.assetsDiscovered.length}</b><span>${isAr ? "أصل مكتشف" : "Assets"}</span></div>
  </div>
  <div class="note">
    ${
      isAr
        ? "قواعد الحوكمة المطبّقة: فاحص النطاق مستقل عن الذكاء الاصطناعي وARTEX · كل نتيجة مرتبطة بمصدر ودليل وتوقيت · ممنوع اعتماد استنتاجات AI تلقائياً · المحركات الفاشلة أو المتخطاة موثّقة بشفافية."
        : "Governance Rules Enforced: Independent Scope Checker outside AI/ARTEX · Source, evidence & timestamp on every finding · AI inferences locked until human verification · Failed/skipped engines explicitly reported."
    }
  </div>

  <h2>2. ${isAr ? "النطاق والمنهجية وحالة المحركات" : "Scope, Methodology & Engine Transparency"}</h2>
  <table>
    <thead><tr><th>${isAr ? "المحرك" : "Engine"}</th><th>${isAr ? "الحالة" : "Status"}</th><th>${isAr ? "الأدلة" : "Evidence"}</th><th>${isAr ? "التفاصيل" : "Summary"}</th></tr></thead>
    <tbody>
      ${run.engines
        .map(
          (e) =>
            `<tr><td>${escapeHtml(isAr ? e.labelAr : e.label)}</td><td><code>${escapeHtml(e.status.toUpperCase())}</code></td><td>${e.evidenceCount}</td><td>${escapeHtml(e.summary)}${e.reason ? ` (${escapeHtml(e.reason)})` : ""}</td></tr>`
        )
        .join("")}
    </tbody>
  </table>

  <h2>3. ${isAr ? "جرد الأصول (Asset Inventory)" : "Asset Inventory"}</h2>
  <ul>${run.assetsDiscovered
    .slice(0, 40)
    .map(
      (a) =>
        `<li><code>${escapeHtml(a.value)}</code> — ${escapeHtml(a.kind)} · ${escapeHtml(a.source)} · ${escapeHtml(a.detail)}</li>`
    )
    .join("")}</ul>

  <h2>4. ${isAr ? "النتائج الأمنية (Security Findings)" : "Security Findings"}</h2>
  ${renderFindingRows([...confirmed, ...potential])}

  <h2>5. ${isAr ? "الأدلة وروابط Cross-Engine Intelligence" : "Evidence & Cross-Engine Intelligence"}</h2>
  ${
    run.crossEngineLinks.length === 0
      ? `<p class="muted">${isAr ? "لا توجد روابط مسجلة." : "No cross-engine links."}</p>`
      : run.crossEngineLinks
          .map(
            (l) =>
              `<div class="finding"><strong>${escapeHtml(l.title)}</strong> <span class="meta">(${escapeHtml(l.engines.join(" ↔ "))} · ${escapeHtml(l.knowledgeRef)})</span><p>${escapeHtml(l.relationSummary)}</p><p class="muted">${escapeHtml(l.disclaimer)}</p></div>`
          )
          .join("")
  }

  <h2>6. ${isAr ? "ترتيب المخاطر (Risk Prioritization)" : "Risk Prioritization"}</h2>
  <table><thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead>
  <tbody><tr>
    <td>${run.findings.filter((f) => f.severity === "critical").length}</td>
    <td>${run.findings.filter((f) => f.severity === "high").length}</td>
    <td>${run.findings.filter((f) => f.severity === "medium").length}</td>
    <td>${run.findings.filter((f) => f.severity === "low").length}</td>
    <td>${run.findings.filter((f) => f.severity === "info").length}</td>
  </tr></tbody></table>

  <h2>7. MITRE ATT&CK / CWE / CVE / CVSS Mapping</h2>
  <table><thead><tr><th>${isAr ? "النتيجة" : "Finding"}</th><th>MITRE</th><th>CWE</th><th>CVE</th><th>CVSS</th></tr></thead>
  <tbody>${run.findings
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.title)}</td><td><code>${escapeHtml(f.mitre ?? "-")}</code></td><td><code>${escapeHtml(f.cwe ?? "-")}</code></td><td><code>${escapeHtml(f.cve ?? "-")}</code></td><td><code>${escapeHtml(String(f.cvss ?? "-"))}</code></td></tr>`
    )
    .join("")}</tbody></table>

  <h2>8. ${isAr ? "النتائج غير المؤكدة والإنذارات الكاذبة" : "False Positives & Unconfirmed"}</h2>
  ${renderFindingRows(unconfirmed)}

  <h2>9. ${isAr ? "خطة الإصلاح (Remediation Plan)" : "Remediation Plan"}</h2>
  <ol>${run.findings
    .filter((f) => f.validationStatus !== "false_positive")
    .map(
      (f) =>
        `<li><b>[${escapeHtml(f.severity.toUpperCase())}]</b> ${escapeHtml(f.title)} — ${escapeHtml(f.remediation)}</li>`
    )
    .join("")}</ol>

  <h2>10. ${isAr ? "حالة إعادة الاختبار (Retesting Status)" : "Retesting Status"}</h2>
  <table><thead><tr><th>${isAr ? "النتيجة" : "Finding"}</th><th>${isAr ? "التصنيف" : "Validation"}</th><th>${isAr ? "إعادة الاختبار" : "Retest"}</th><th>${isAr ? "ملاحظة المراجع" : "Reviewer Note"}</th></tr></thead>
  <tbody>${run.findings
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.title)}</td><td>${escapeHtml(validationLabel(f.validationStatus, lang))}</td><td>${escapeHtml(retestLabel(f.retestStatus, lang))}</td><td>${escapeHtml(f.reviewerNote || "-")}</td></tr>`
    )
    .join("")}</tbody></table>

  <footer>CYBER CONQUER 4 × ARTEX · Defensive Authorized Assessment Report · ${escapeHtml(run.completedAt)}</footer>
</div>
</body>
</html>`;
}

export function buildMasterReportJson(run: AutonomousRunRecord): string {
  return JSON.stringify(
    {
      schema: "CONQUER_MASTER_REPORT_V1",
      governanceRulesEnforced: {
        independentScopeChecker: true,
        sourceEvidenceTimestampOnEveryFinding: true,
        aiInferenceCannotAutoConfirm: true,
        engineFailuresExplicitlyReported: true,
        nonCausalCrossEngineCorrelation: true,
      },
      report: run,
    },
    null,
    2
  );
}
