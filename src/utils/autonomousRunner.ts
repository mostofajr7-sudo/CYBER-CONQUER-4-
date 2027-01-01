import type { AssetNode, ExplorationNode, HttpEvidence } from "../types/artex";
import type {
  AutonomousAsset,
  AutonomousEngineId,
  AutonomousEngineResult,
  AutonomousFinding,
  AutonomousRunRecord,
  AutonomousSeverity,
  CrossEngineLink,
  PassiveCheckResponse,
} from "../types/autonomous";
import type {
  AuditLogEntry,
  CodeReviewRecord,
  CustodyItem,
  NmapHostRecord,
  ThreatAnalysisRecord,
} from "../types/conquer";
import type { VulnRecord, WatchlistItem } from "../types/expansion";
import type { PentestFinding } from "../types/pentest";

export interface AutonomousRunContext {
  title: string;
  target: string;
  authorizationRef: string;
  writtenAuthConfirmed: boolean;
  externalCheckApproved: boolean;
  scopeDecision: "allow" | "deny";
  scopeReason: string;
  enabledEngines: AutonomousEngineId[];
  reportLanguage: "ar" | "en";
  emergencyStop: boolean;
  // Live workspace data sources
  assets: AssetNode[];
  nmapHosts: NmapHostRecord[];
  httpEvidences: HttpEvidence[];
  codeReviews: CodeReviewRecord[];
  threats: ThreatAnalysisRecord[];
  cachedVulns: VulnRecord[];
  watchlist: WatchlistItem[];
  custodyItems: CustodyItem[];
  auditLogs: AuditLogEntry[];
  explorations: ExplorationNode[];
  pentestFindings: PentestFinding[];
}

export async function sha256Short(text: string): Promise<string> {
  if (typeof window !== "undefined" && window.crypto?.subtle) {
    const data = new TextEncoder().encode(text);
    const digest = await window.crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  return `local-${text.length}-${Date.now().toString(16)}`;
}

function normalizeHost(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase();
    }
  } catch {
    // ignore invalid URL
  }
  return trimmed.split("/")[0].split(":")[0];
}

function severityRank(s: AutonomousSeverity): number {
  switch (s) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    default:
      return 1;
  }
}

export async function executeAutonomousWorkflow(
  ctx: AutonomousRunContext
): Promise<AutonomousRunRecord> {
  const runStartedAt = new Date().toISOString();
  const host = normalizeHost(ctx.target);
  const assetsDiscovered: AutonomousAsset[] = [];
  const rawFindings: AutonomousFinding[] = [];
  const engineResults: AutonomousEngineResult[] = [];

  const targetKind: AutonomousAsset["kind"] = /^https?:\/\//i.test(ctx.target.trim())
    ? "url"
    : /^\d{1,3}(\.\d{1,3}){3}/.test(host)
    ? "ip"
    : "domain";

  assetsDiscovered.push({
    value: ctx.target.trim(),
    kind: targetKind,
    source: "Assessment Manager",
    detail: `هدف المهمة المصرح بها (${ctx.authorizationRef || "غير محدد"})`,
  });

  const pushFinding = async (
    f: Omit<AutonomousFinding, "id" | "sha256" | "mergedSources" | "retestStatus" | "reviewerNote">
  ) => {
    const hash = await sha256Short(`${f.sourceEngine}|${f.target}|${f.title}|${f.evidence}`);
    rawFindings.push({
      ...f,
      id: `af-${f.sourceEngine}-${Date.now()}-${rawFindings.length}`,
      mergedSources: [f.sourceEngine],
      sha256: hash,
      retestStatus: "pending",
      reviewerNote: "",
    });
  };

  // Run all 6 engines in parallel via Promise.allSettled so no single failure hides or crashes others
  const engineTasks: Array<Promise<AutonomousEngineResult>> = [
    // 1. Nmap Engine
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("nmap")) {
        return {
          engineId: "nmap",
          label: "Nmap Engine",
          labelAr: "محرك الشبكة Nmap",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      const matchedHosts = ctx.nmapHosts.filter(
        (h) =>
          !host ||
          h.ip.toLowerCase().includes(host) ||
          (h.hostname ?? "").toLowerCase().includes(host) ||
          host.includes(h.ip.toLowerCase())
      );
      const hostsToInspect = matchedHosts.length > 0 ? matchedHosts : ctx.nmapHosts.slice(0, 5);
      let evCount = 0;
      for (const h of hostsToInspect) {
        assetsDiscovered.push({
          value: h.hostname ? `${h.ip} (${h.hostname})` : h.ip,
          kind: "ip",
          source: "Nmap Engine",
          detail: `${h.ports.length} منفذ مفتوح مستورد`,
        });
        for (const p of h.ports) {
          evCount++;
          assetsDiscovered.push({
            value: `${h.ip}:${p.port}/${p.protocol}`,
            kind: "service",
            source: "Nmap Engine",
            detail: `${p.service}${p.version ? ` ${p.version}` : ""}`,
          });
          if ([21, 23, 445, 3389, 3306, 5432, 6379].includes(p.port)) {
            await pushFinding({
              sourceEngine: "nmap",
              isAiInference: false,
              title: `خدمة شبكة حساسة مكشوفة: ${p.service} على منفذ ${p.port}`,
              target: `${h.ip}:${p.port}`,
              severity: p.port === 23 || p.port === 6379 ? "high" : "medium",
              cwe: "CWE-284",
              cvss: p.port === 23 ? 7.5 : 5.3,
              mitre: "T1046",
              evidence: `Nmap record: ${h.ip} ${p.port}/${p.protocol} ${p.state} ${p.service} ${p.version ?? ""}`.trim(),
              timestamp: startedAt,
              validationStatus: "potential",
              remediation: "تحقق من ضرورة إتاحة المنفذ، قيد الوصول عبر جدار الحماية، وفعّل التشفير والمصادقة القوية.",
            });
          }
        }
      }
      return {
        engineId: "nmap",
        label: "Nmap Engine",
        labelAr: "محرك الشبكة Nmap",
        status: hostsToInspect.length > 0 ? "completed" : "partial",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary:
          matchedHosts.length > 0
            ? `طوبِق ${matchedHosts.length} مضيف مع الهدف (${evCount} خدمة/منفذ).`
            : hostsToInspect.length > 0
            ? `لم يتطابق الهدف نصياً؛ تمت مراجعة ${hostsToInspect.length} مضيفات محلية من المختبر (${evCount} منفذ).`
            : "لا توجد مخرجات Nmap مستوردة حالياً في المختبر.",
        evidenceCount: evCount,
        reason: hostsToInspect.length === 0 ? "لا توجد بيانات Nmap مستوردة." : undefined,
      };
    })(),

    // 2. Web Security Engine (Local HTTP Evidences + Optional Human-Approved Passive Check)
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("web")) {
        return {
          engineId: "web",
          label: "Web Security",
          labelAr: "محرك أمن الويب",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      let evCount = 0;
      let externalNote = "";
      let externalFailedReason: string | undefined;

      // Local HTTP evidences
      for (const ev of ctx.httpEvidences.slice(0, 8)) {
        evCount++;
        const sev = (["critical", "high", "medium", "low", "info"].includes(ev.severity)
          ? ev.severity
          : "medium") as AutonomousSeverity;
        await pushFinding({
          sourceEngine: "web",
          isAiInference: false,
          title: ev.title,
          target: ev.assetId || ctx.target,
          severity: sev,
          cwe: "CWE-693",
          mitre: "T1190",
          evidence: `HTTP Evidence (${ev.title}): ${ev.analysisSummary || "تحليل طلب/استجابة HTTP"}`.slice(0, 320),
          timestamp: ev.createdAt || startedAt,
          validationStatus: "potential",
          remediation: ev.remediation?.[0] ?? "راجع ترويسات الحماية والتحقق من المدخلات في تطبيق الويب.",
        });
      }

      // Authorized Pentest findings relevant to Web (SQLmap/FFUF)
      for (const ptf of ctx.pentestFindings.filter(
        (f) => f.adapterId === "sqlmap" || f.adapterId === "ffuf"
      )) {
        evCount++;
        await pushFinding({
          sourceEngine: "web",
          isAiInference: false,
          title: `[${ptf.adapterId.toUpperCase()}] ${ptf.title}`,
          target: ptf.target,
          severity: ptf.severity,
          cwe: ptf.cwe,
          evidence: ptf.evidenceSnippet.slice(0, 320),
          timestamp: ptf.ingestedAt,
          validationStatus: ptf.validationStatus === "confirmed" ? "confirmed" : "potential",
          remediation: ptf.remediation,
        });
      }

      // Optional human-approved passive check on authorized external URL
      if (ctx.externalCheckApproved && !ctx.emergencyStop) {
        try {
          const resp = await fetch("/api/conquer/autonomous/passive-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              target: ctx.target,
              humanApproved: true,
            }),
          });
          const data = (await resp.json()) as PassiveCheckResponse;
          if (!resp.ok) {
            externalFailedReason = data.error ?? `HTTP ${resp.status}`;
            externalNote = `فشل الفحص الخارجي السلبي: ${externalFailedReason}`;
          } else {
            evCount += 1 + data.missingSecurityHeaders.length;
            externalNote = `اكتمل فحص الترويسات السلبي (HTTP ${data.statusCode} · الخادم: ${data.serverBanner}).`;
            assetsDiscovered.push({
              value: data.targetUrl,
              kind: "url",
              source: "Web Security (Passive)",
              detail: `HTTP ${data.statusCode} · HTTPS: ${data.httpsEnforced ? "نعم" : "لا"}`,
            });
            for (const mh of data.missingSecurityHeaders) {
              await pushFinding({
                sourceEngine: "web",
                isAiInference: false,
                title: `ترويسة أمان HTTP مفقودة/مكشوفة: ${mh.header}`,
                target: data.targetUrl,
                severity: mh.severity,
                cwe: mh.cwe,
                cvss: mh.severity === "medium" ? 4.3 : 2.6,
                mitre: "T1592",
                evidence: `Passive Header Check @ ${data.checkedAt} (HTTP ${data.statusCode}): ${mh.header}`,
                timestamp: data.checkedAt,
                validationStatus: "potential",
                remediation: mh.remediation,
              });
            }
          }
        } catch (err) {
          externalFailedReason =
            err instanceof Error ? err.message : "خطأ شبكة أثناء الفحص السلبي";
          externalNote = `تعذر الاتصال بالخادم للفحص السلبي: ${externalFailedReason}`;
        }
      } else if (!ctx.externalCheckApproved) {
        externalNote = "الفحص الخارجي متخطى (لم تُفعّل الموافقة البشرية للاتصال الخارجي).";
      }

      return {
        engineId: "web",
        label: "Web Security",
        labelAr: "محرك أمن الويب",
        status: externalFailedReason ? "partial" : evCount > 0 ? "completed" : "partial",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary: `تم تحليل ${ctx.httpEvidences.length} دليل HTTP وربط مخرجات الويب. ${externalNote}`,
        evidenceCount: evCount,
        reason: externalFailedReason,
      };
    })(),

    // 3. Code Review Engine
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("code")) {
        return {
          engineId: "code",
          label: "Code Review",
          labelAr: "محرك مراجعة الكود",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      let evCount = 0;
      for (const review of ctx.codeReviews.slice(0, 6)) {
        for (const f of review.findings.slice(0, 6)) {
          evCount++;
          await pushFinding({
            sourceEngine: "code",
            isAiInference: false,
            title: `[${review.language}] ${f.issue}`,
            target: review.title,
            severity: f.severity,
            cwe: f.cweId || "CWE-703",
            mitre: f.mitreId || "T1190",
            evidence: `${review.title} (${review.language}, line ${f.line}) — ${f.impact || f.issue}`.slice(0, 320),
            timestamp: review.createdAt || startedAt,
            validationStatus: "potential",
            remediation: f.remediation || "أصلح النمط الأمني في الشيفرة وأضف اختبار وحدة يمنع تكراره.",
          });
        }
      }
      return {
        engineId: "code",
        label: "Code Review",
        labelAr: "محرك مراجعة الكود",
        status: ctx.codeReviews.length > 0 ? "completed" : "partial",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary:
          ctx.codeReviews.length > 0
            ? `تم ربط ${ctx.codeReviews.length} مراجعة كود (${evCount} ملاحظة أمنية).`
            : "لا توجد مراجعات كود محفوظة حالياً في المختبر.",
        evidenceCount: evCount,
        reason: ctx.codeReviews.length === 0 ? "No saved code reviews" : undefined,
      };
    })(),

    // 4. Threat Intel Engine
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("threat")) {
        return {
          engineId: "threat",
          label: "Threat Intel",
          labelAr: "محرك استخبارات التهديدات",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      let evCount = 0;
      for (const th of ctx.threats.slice(0, 6)) {
        evCount++;
        await pushFinding({
          sourceEngine: "threat",
          isAiInference: false,
          title: `تحليل تهديد: ${th.title} (${th.classification})`,
          target: th.iocs[0]?.value || ctx.target,
          severity: th.severity,
          mitre: th.mitreMappings?.[0]?.id || "T1595",
          evidence: `IOCs: ${th.iocs.map((i) => i.value).slice(0, 4).join(", ") || "N/A"} | Confidence: ${th.confidence}`,
          timestamp: th.createdAt || startedAt,
          validationStatus: "potential",
          remediation: th.recommendations?.[0] || "احجب المؤشرات المؤكدة وراجع السجلات التاريخية للاتصالات.",
        });
      }
      for (const v of ctx.cachedVulns.slice(0, 4)) {
        evCount++;
        await pushFinding({
          sourceEngine: "threat",
          isAiInference: false,
          title: `مرجع CISA KEV: ${v.cveId} — ${v.vendor} ${v.product}`,
          target: ctx.target,
          severity: v.knownRansomware ? "high" : "medium",
          cve: v.cveId,
          cvss: v.knownRansomware ? 8.8 : 7.0,
          mitre: "T1190",
          evidence: `CISA KEV Feed: ${v.title} (Due: ${v.dueDate || "N/A"})`,
          timestamp: v.dateAdded || startedAt,
          validationStatus: "potential",
          remediation: v.requiredAction || "تحقق من تأثر الإصدار لديك وطبق التحديث الأمني الرسمي فوراً.",
        });
      }
      return {
        engineId: "threat",
        label: "Threat Intel",
        labelAr: "محرك استخبارات التهديدات",
        status: evCount > 0 ? "completed" : "partial",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary: `تمت مقاطعة ${ctx.threats.length} تحليل تهديد و${ctx.cachedVulns.length} سجل CISA KEV و${ctx.watchlist.length} عنصر مراقبة.`,
        evidenceCount: evCount,
        reason: evCount === 0 ? "لا توجد تهديدات أو مزامنة CISA KEV محفوظة." : undefined,
      };
    })(),

    // 5. Log Analysis & Forensics Engine
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("logs")) {
        return {
          engineId: "logs",
          label: "Log Analysis",
          labelAr: "محرك السجلات والجنائيات",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      const deniedLogs = ctx.auditLogs.filter((l) => l.decision === "deny");
      let evCount = ctx.custodyItems.length + deniedLogs.length;

      for (const c of ctx.custodyItems.slice(0, 4)) {
        assetsDiscovered.push({
          value: c.evidenceName,
          kind: "service",
          source: "Log Analysis",
          detail: `حيازة SHA-256: ${c.sha256.slice(0, 10)}... (${c.integrityStatus})`,
        });
        if (c.integrityStatus !== "verified") {
          await pushFinding({
            sourceEngine: "logs",
            isAiInference: false,
            title: `تنبيه سلامة حيازة دليل: ${c.evidenceName}`,
            target: c.evidenceName,
            severity: "medium",
            cwe: "CWE-354",
            mitre: "T1070",
            evidence: `Integrity status: ${c.integrityStatus} | SHA-256: ${c.sha256}`,
            timestamp: c.receivedAt || startedAt,
            validationStatus: "potential",
            remediation: "أعد احتساب البصمة SHA-256 من النسخة الأصلية وتحقق من سلسلة الحيازة.",
          });
        }
      }

      if (deniedLogs.length > 0) {
        await pushFinding({
          sourceEngine: "logs",
          isAiInference: false,
          title: `رصد ${deniedLogs.length} قرار حظر أمني في سجل التدقيق`,
          target: ctx.target,
          severity: "info",
          mitre: "T1078",
          evidence: deniedLogs
            .slice(0, 3)
            .map((l) => `${l.timestamp.slice(11, 19)} ${l.action} -> ${l.target}`)
            .join(" | "),
          timestamp: deniedLogs[0].timestamp,
          validationStatus: "potential",
          remediation: "راجع الأهداف المحظورة وتأكد أنها محاولات مصرح بها أو حدث سياسة النطاق عند الحاجة.",
        });
      }

      return {
        engineId: "logs",
        label: "Log Analysis",
        labelAr: "محرك السجلات والجنائيات",
        status: evCount > 0 ? "completed" : "partial",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary: `تمت مراجعة ${ctx.custodyItems.length} عنصر حيازة SHA-256 و${deniedLogs.length} حدث حظر من أصل ${ctx.auditLogs.length} سجل تدقيق.`,
        evidenceCount: evCount,
      };
    })(),

    // 6. ARTEX Core (Strictly locked as AI hypotheses — NEVER auto-confirmed!)
    (async (): Promise<AutonomousEngineResult> => {
      const start = Date.now();
      const startedAt = new Date().toISOString();
      if (!ctx.enabledEngines.includes("artex")) {
        return {
          engineId: "artex",
          label: "ARTEX",
          labelAr: "نواة الاستكشاف ARTEX",
          status: "skipped",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "تم تخطي المحرك بواسطة المستخدم.",
          evidenceCount: 0,
          reason: "Disabled by operator",
        };
      }
      if (ctx.emergencyStop) {
        return {
          engineId: "artex",
          label: "ARTEX",
          labelAr: "نواة الاستكشاف ARTEX",
          status: "failed",
          startedAt,
          finishedAt: new Date().toISOString(),
          durationMs: Date.now() - start,
          summary: "توقف ARTEX بسبب تفعيل الإيقاف الطارئ (Emergency Stop).",
          evidenceCount: 0,
          reason: "Emergency Stop engaged",
        };
      }
      let evCount = 0;
      for (const exp of ctx.explorations.slice(0, 4)) {
        evCount++;
        await pushFinding({
          sourceEngine: "artex",
          isAiInference: true,
          title: `فرضية استكشاف ARTEX: ${exp.title}`,
          target: ctx.target,
          severity: exp.riskLevel === "high" ? "medium" : "low",
          mitre: "T1595",
          evidence: `ARTEX Hypothesis (status=${exp.status}): ${exp.suggestedCheck}`.slice(0, 320),
          timestamp: startedAt,
          // RULE 3: AI inference can NEVER start as confirmed!
          validationStatus: "ai_hypothesis_pending",
          remediation: "يتطلب هذا المقترح تحققاً بشرياً مستقلاً بدليل تقني قبل تحويله إلى نتيجة مؤكدة.",
        });
      }
      // Also attach one deterministic AI synthesis hypothesis note for manual triage
      evCount++;
      await pushFinding({
        sourceEngine: "artex",
        isAiInference: true,
        title: `توصية مراجعة سطح الهجوم للهدف ${host || ctx.target}`,
        target: ctx.target,
        severity: "info",
        cwe: "CWE-200",
        mitre: "T1592",
        evidence: "ملاحظة استكشافية مولّدة للمراجعة البشرية — لا تُعدّ إثباتاً لوجود ثغرة بمفردها.",
        timestamp: startedAt,
        validationStatus: "ai_hypothesis_pending",
        remediation: "تحقق من مطابقة الخدمات الظاهرة مع جرد الأصول المعتمد وسياسة الصلاحيات.",
      });
      return {
        engineId: "artex",
        label: "ARTEX",
        labelAr: "نواة الاستكشاف ARTEX",
        status: "completed",
        startedAt,
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        summary: `أُنشئت ${evCount} فرضية استكشافية مقفلة بانتظار المراجعة البشرية (ممنوع تأكيدها تلقائياً).`,
        evidenceCount: evCount,
      };
    })(),
  ];

  const settled = await Promise.allSettled(engineTasks);
  settled.forEach((s) => {
    if (s.status === "fulfilled") {
      engineResults.push(s.value);
    } else {
      const now = new Date().toISOString();
      engineResults.push({
        engineId: "artex",
        label: "Engine Error",
        labelAr: "خطأ غير متوقع في محرك",
        status: "failed",
        startedAt: now,
        finishedAt: now,
        durationMs: 0,
        summary: "فشل أحد المحركات أثناء التشغيل المتوازي.",
        evidenceCount: 0,
        reason: s.reason instanceof Error ? s.reason.message : String(s.reason),
      });
    }
  });

  // Deduplicate findings by normalized (target + title) while merging sourceEngine references
  const dedupMap = new Map<string, AutonomousFinding>();
  for (const f of rawFindings) {
    const key = `${f.target.toLowerCase()}::${f.title.toLowerCase()}`;
    const existing = dedupMap.get(key);
    if (existing) {
      if (!existing.mergedSources.includes(f.sourceEngine)) {
        existing.mergedSources.push(f.sourceEngine);
      }
      if (severityRank(f.severity) > severityRank(existing.severity)) {
        existing.severity = f.severity;
      }
    } else {
      dedupMap.set(key, f);
    }
  }
  const deduplicatedFindings = Array.from(dedupMap.values()).sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity)
  );

  // Build Cross-Engine Intelligence links (strictly NON-CAUSAL!)
  const crossEngineLinks: CrossEngineLink[] = [];
  const enginesWithFindings = Array.from(
    new Set(deduplicatedFindings.map((f) => f.sourceEngine))
  );
  if (enginesWithFindings.includes("nmap") && enginesWithFindings.includes("web")) {
    const nmapItem = deduplicatedFindings.find((f) => f.sourceEngine === "nmap");
    const webItem = deduplicatedFindings.find((f) => f.sourceEngine === "web");
    if (nmapItem && webItem) {
      crossEngineLinks.push({
        id: `cei-nmap-web-${Date.now()}`,
        title: "ترابط خدمة شبكة مع ملاحظة أمن ويب",
        target: ctx.target,
        engines: ["nmap", "web"],
        evidenceRefs: [nmapItem.sha256.slice(0, 12), webItem.sha256.slice(0, 12)],
        knowledgeRef: webItem.cwe || nmapItem.cwe || "CWE-693 / MITRE T1190",
        relationSummary: `رصد محرك الشبكة "${nmapItem.title}" بينما سجل محرك الويب "${webItem.title}".`,
        disclaimer:
          "ملاحظة ترابط غير سببية: وجود هاتين الملاحظتين معاً لا يثبت علاقة سببية أو وجود ثغرة قابلة للاستغلال دون تحقق بشري مستقل.",
      });
    }
  }
  if (enginesWithFindings.includes("code") && enginesWithFindings.includes("threat")) {
    const codeItem = deduplicatedFindings.find((f) => f.sourceEngine === "code");
    const threatItem = deduplicatedFindings.find((f) => f.sourceEngine === "threat");
    if (codeItem && threatItem) {
      crossEngineLinks.push({
        id: `cei-code-threat-${Date.now()}`,
        title: "تقاطع مراجعة الكود مع استخبارات التهديدات/KEV",
        target: ctx.target,
        engines: ["code", "threat"],
        evidenceRefs: [codeItem.sha256.slice(0, 12), threatItem.sha256.slice(0, 12)],
        knowledgeRef: threatItem.cve || codeItem.cwe || "CWE-703 / CISA KEV",
        relationSummary: `لوحظت ملاحظة برمجية "${codeItem.title}" بالتوازي مع مرجع تهديد "${threatItem.title}".`,
        disclaimer:
          "ملاحظة ترابط غير سببية: يجب التحقق من مطابقة الإصدار ومسار التنفيذ قبل الجزم بوجود أثر أمني فعلي.",
      });
    }
  }
  if (enginesWithFindings.includes("nmap") && enginesWithFindings.includes("logs")) {
    const nmapItem = deduplicatedFindings.find((f) => f.sourceEngine === "nmap");
    const logItem = deduplicatedFindings.find((f) => f.sourceEngine === "logs");
    if (nmapItem && logItem) {
      crossEngineLinks.push({
        id: `cei-nmap-logs-${Date.now()}`,
        title: "ربط سطح الشبكة مع سجلات التدقيق والحيازة",
        target: ctx.target,
        engines: ["nmap", "logs"],
        evidenceRefs: [nmapItem.sha256.slice(0, 12), logItem.sha256.slice(0, 12)],
        knowledgeRef: "MITRE T1046 / T1078",
        relationSummary: `أظهر محرك الشبكة "${nmapItem.title}" مع رصد "${logItem.title}" في السجلات.`,
        disclaimer:
          "ملاحظة ترابط غير سببية: السجلات تدعم المراجعة البشرية فقط ولا تثبت اختراقاً بمفردها.",
      });
    }
  }
  if (enginesWithFindings.includes("artex") && crossEngineLinks.length === 0 && deduplicatedFindings.length >= 2) {
    const aiItem = deduplicatedFindings.find((f) => f.sourceEngine === "artex");
    const nonAi = deduplicatedFindings.find((f) => f.sourceEngine !== "artex");
    if (aiItem && nonAi) {
      crossEngineLinks.push({
        id: `cei-artex-${Date.now()}`,
        title: "مقترح ARTEX مرتبط بدليل مرصود",
        target: ctx.target,
        engines: [nonAi.sourceEngine, "artex"],
        evidenceRefs: [nonAi.sha256.slice(0, 12), aiItem.sha256.slice(0, 12)],
        knowledgeRef: nonAi.cwe || nonAi.mitre || "MITRE ATT&CK",
        relationSummary: `ارتبطت فرضية ARTEX "${aiItem.title}" مع دليل "${nonAi.title}".`,
        disclaimer:
          "تنبيه حوكمة: فرضيات ARTEX تبقى مقفلة بانتظار التحقق البشري ولا تُعدّ نتائج مؤكدة تلقائياً.",
      });
    }
  }

  // Deduplicate assets
  const assetMap = new Map<string, AutonomousAsset>();
  for (const a of assetsDiscovered) {
    const key = `${a.kind}::${a.value.toLowerCase()}`;
    if (!assetMap.has(key)) assetMap.set(key, a);
  }

  return {
    id: `auto-${Date.now()}`,
    title: ctx.title.trim() || `تقييم شامل للهدف ${ctx.target.trim()}`,
    target: ctx.target.trim(),
    authorizationRef: ctx.authorizationRef.trim() || "PENDING-ROE",
    writtenAuthConfirmed: ctx.writtenAuthConfirmed,
    externalCheckApproved: ctx.externalCheckApproved,
    scopeDecision: ctx.scopeDecision,
    scopeReason: ctx.scopeReason,
    createdAt: runStartedAt,
    completedAt: new Date().toISOString(),
    enabledEngines: ctx.enabledEngines,
    engines: engineResults,
    assetsDiscovered: Array.from(assetMap.values()),
    findings: deduplicatedFindings,
    crossEngineLinks,
    reportLanguage: ctx.reportLanguage,
  };
}
