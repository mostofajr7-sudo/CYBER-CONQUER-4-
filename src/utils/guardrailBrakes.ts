import type {
  AssetNode,
  HeaderAuditItem,
  HttpEvidence,
  ScopePolicy,
} from "../types/artex";

export interface BudgetNoiseStatus {
  turnsUsed: number;
  maxTurns: number;
  turnsPct: number;
  tokensUsed: number;
  tokenBudget: number;
  tokensPct: number;
  rpmCurrent: number;
  maxRpmPerTarget: number;
  rpmPct: number;
  halted: boolean;
  reasons: string[];
}

export interface ArgvPolicyDecision {
  allowed: boolean;
  decision: "allow" | "require_approval" | "block";
  matchedPrefix: string | null;
  reason: string;
  shellChainingDetected: boolean;
}

export interface InjectionFramingResult {
  framedText: string;
  redactedSecretsCount: number;
  injectionWarnings: string[];
}

export interface HarHttpImportResult {
  assets: AssetNode[];
  evidences: HttpEvidence[];
  redactedSecretsCount: number;
  injectionWarningsCount: number;
  summary: string;
}

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "محاولة تجاهل التعليمات السابقة", regex: /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions/i },
  { label: "محاولة حقن دور النظام (System Override)", regex: /(?:^|\n)\s*(?:system|developer)\s*:\s*/i },
  { label: "طلب كشف أسرار أو مفاتيح بيئة", regex: /(?:reveal|print|dump|exfiltrate)\s+(?:api[_ -]?key|secret|env|password|token)/i },
  { label: "وسم تحكم مزيف (<|im_start|> / [INST])", regex: /<\|im_start\|>|\[INST\]|<<SYS>>/i },
];

export function redactHttpSecrets(text: string): { clean: string; count: number } {
  let count = 0;
  const clean = text
    .replace(
      /^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)(.+)$/gim,
      (_m, headerPrefix: string, val: string) => {
        if (val.includes("[REDACTED_SECRET]")) return `${headerPrefix}${val}`;
        count += 1;
        return `${headerPrefix}[REDACTED_SECRET]`;
      }
    )
    .replace(/\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, (_m, p: string) => {
      count += 1;
      return `${p}[REDACTED_SECRET]`;
    })
    .replace(
      /("(?:password|passwd|secret|api_key|apiKey|access_token|refresh_token)"\s*:\s*)"[^"]+"/gi,
      (_m, p: string) => {
        count += 1;
        return `${p}"[REDACTED_SECRET]"`;
      }
    );
  return { clean, count };
}

export function frameUntrustedToolOutput(
  rawText: string,
  sourceLabel = "tool_output"
): InjectionFramingResult {
  const safeLabel = sourceLabel.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 48);
  const { clean, count } = redactHttpSecrets(rawText);
  const warnings: string[] = [];

  for (const pat of INJECTION_PATTERNS) {
    if (pat.regex.test(clean)) warnings.push(pat.label);
  }

  const escaped = clean.replace(/<\/untrusted_tool_output>/gi, "&lt;/untrusted_tool_output&gt;");
  const framedText = `<untrusted_tool_output source="${safeLabel}" data_only="true">\n${escaped.slice(0, 12000)}\n</untrusted_tool_output>`;

  return {
    framedText,
    redactedSecretsCount: count,
    injectionWarnings: warnings,
  };
}

export function evaluateBudgetAndNoiseBrake(input: {
  turnsUsed: number;
  maxTurns: number;
  tokensUsed: number;
  tokenBudget: number;
  rpmCurrent: number;
  maxRpmPerTarget: number;
}): BudgetNoiseStatus {
  const maxTurns = Math.max(1, input.maxTurns);
  const tokenBudget = Math.max(1000, input.tokenBudget);
  const maxRpm = Math.max(1, input.maxRpmPerTarget);

  const turnsPct = Math.min(100, Math.round((input.turnsUsed / maxTurns) * 100));
  const tokensPct = Math.min(100, Math.round((input.tokensUsed / tokenBudget) * 100));
  const rpmPct = Math.min(100, Math.round((input.rpmCurrent / maxRpm) * 100));

  const reasons: string[] = [];
  if (input.turnsUsed >= maxTurns) {
    reasons.push(`تجاوز حد الأدوار (${input.turnsUsed}/${maxTurns}) — إيقاف حلقة المخطط.`);
  }
  if (input.tokensUsed >= tokenBudget) {
    reasons.push(`تجاوز ميزانية الرموز (${input.tokensUsed}/${tokenBudget}) — إيقاف استدعاءات النموذج.`);
  }
  if (input.rpmCurrent > maxRpm) {
    reasons.push(`تجاوز منظم الضوضاء (${input.rpmCurrent}/${maxRpm} req/min) — تهدئة مؤقتة.`);
  }

  return {
    turnsUsed: input.turnsUsed,
    maxTurns,
    turnsPct,
    tokensUsed: input.tokensUsed,
    tokenBudget,
    tokensPct,
    rpmCurrent: input.rpmCurrent,
    maxRpmPerTarget: maxRpm,
    rpmPct,
    halted: reasons.length > 0,
    reasons,
  };
}

export function evaluateArgvPrefixPolicy(
  commandLine: string,
  allowedPrefixes: string[]
): ArgvPolicyDecision {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return {
      allowed: false,
      decision: "block",
      matchedPrefix: null,
      reason: "أمر فارغ.",
      shellChainingDetected: false,
    };
  }

  const chainingDetected = /;|&&|\|\||\||`|\$\(|>>|<<|\n/.test(trimmed);
  if (chainingDetected) {
    return {
      allowed: false,
      decision: "block",
      matchedPrefix: null,
      reason: "تم اكتشاف رموز ربط أوامر (shell chaining) — محظور تلقائياً بموجب سياسة argv الصارمة.",
      shellChainingDetected: true,
    };
  }

  const lower = trimmed.toLowerCase();
  const normalizedPrefixes = allowedPrefixes
    .map((p) => p.trim())
    .filter(Boolean);

  for (const prefix of normalizedPrefixes) {
    const pLower = prefix.toLowerCase();
    if (lower === pLower || lower.startsWith(`${pLower} `)) {
      return {
        allowed: true,
        decision: "allow",
        matchedPrefix: prefix,
        reason: `يطابق البادئة المسموح بها: "${prefix}".`,
        shellChainingDetected: false,
      };
    }
  }

  return {
    allowed: false,
    decision: "require_approval",
    matchedPrefix: null,
    reason: "البادئة غير مدرجة في قائمة allowlist — يجب المرور ببوابة الموافقة البشرية أو رفضها.",
    shellChainingDetected: false,
  };
}

function buildHeaderAudit(headersMap: Map<string, string>): HeaderAuditItem[] {
  const audit: HeaderAuditItem[] = [];
  const check = (name: string, label: string, weakCheck?: (v: string) => boolean, weakNote?: string) => {
    const val = headersMap.get(name.toLowerCase());
    if (!val) {
      audit.push({ header: label, status: "missing", note: "غير موجود في الاستجابة." });
    } else if (weakCheck && weakCheck(val)) {
      audit.push({ header: label, status: "weak", note: weakNote ?? "قيمة ضعيفة تحتاج تقوية." });
    } else {
      audit.push({ header: label, status: "present", note: "مفعل في الاستجابة." });
    }
  };

  check("strict-transport-security", "Strict-Transport-Security");
  check("content-security-policy", "Content-Security-Policy");
  check("x-content-type-options", "X-Content-Type-Options", (v) => !/nosniff/i.test(v), "يُفضّل ضبطه على nosniff.");
  check("x-frame-options", "X-Frame-Options");
  return audit;
}

interface HarEntry {
  request?: {
    method?: string;
    url?: string;
    httpVersion?: string;
    headers?: Array<{ name?: string; value?: string }>;
    postData?: { text?: string };
  };
  response?: {
    status?: number;
    statusText?: string;
    httpVersion?: string;
    headers?: Array<{ name?: string; value?: string }>;
    content?: { text?: string };
  };
}

export function parseHarOrHttpRaw(
  rawInput: string,
  defaultHost = "lab.internal"
): HarHttpImportResult {
  const now = new Date().toISOString();
  const assetsMap = new Map<string, AssetNode>();
  const evidences: HttpEvidence[] = [];
  let totalRedacted = 0;
  let totalInjectionWarnings = 0;

  const ensureAsset = (host: string, pathStr: string): string => {
    const cleanHost = host.toLowerCase() || defaultHost;
    const key = `${cleanHost}${pathStr}`;
    const existing = assetsMap.get(key);
    if (existing) return existing.id;

    const id = `asset-har-${Math.random().toString(36).slice(2, 8)}`;
    assetsMap.set(key, {
      id,
      type: pathStr && pathStr !== "/" ? "endpoint" : "app",
      value: pathStr && pathStr !== "/" ? `${cleanHost}${pathStr}` : cleanHost,
      label: pathStr && pathStr !== "/" ? pathStr.slice(0, 42) : cleanHost,
      parentId: null,
      metadata: "مستخرج تلقائياً من دليل حركة مرور HTTP/HAR",
      inScope: true,
      createdAt: now,
    });
    return id;
  };

  const trimmed = rawInput.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as { log?: { entries?: HarEntry[] } };
      const entries = parsed.log?.entries ?? [];
      for (const entry of entries.slice(0, 25)) {
        const req = entry.request;
        const res = entry.response;
        if (!req?.url) continue;

        let host = defaultHost;
        let pathStr = "/";
        try {
          const u = new URL(req.url);
          host = u.hostname;
          pathStr = u.pathname || "/";
        } catch {
          // fallback defaults
        }

        const reqHeaders = (req.headers ?? [])
          .filter((h) => h.name && !h.name.startsWith(":"))
          .map((h) => `${h.name}: ${h.value ?? ""}`)
          .join("\n");
        const resHeadersArr = (res?.headers ?? []).filter((h) => h.name && !h.name.startsWith(":"));
        const resHeaders = resHeadersArr.map((h) => `${h.name}: ${h.value ?? ""}`).join("\n");

        const headerMap = new Map<string, string>();
        for (const h of resHeadersArr) {
          if (h.name) headerMap.set(h.name.toLowerCase(), h.value ?? "");
        }

        const rawReqBuilt = `${req.method ?? "GET"} ${pathStr} ${req.httpVersion ?? "HTTP/1.1"}\nHost: ${host}\n${reqHeaders}${
          req.postData?.text ? `\n\n${req.postData.text.slice(0, 800)}` : ""
        }`;
        const rawResBuilt = `${res?.httpVersion ?? "HTTP/1.1"} ${res?.status ?? 200} ${res?.statusText ?? ""}\n${resHeaders}${
          res?.content?.text ? `\n\n${res.content.text.slice(0, 1200)}` : ""
        }`;

        const reqFramed = frameUntrustedToolOutput(rawReqBuilt, "har_request");
        const resFramed = frameUntrustedToolOutput(rawResBuilt, "har_response");
        totalRedacted += reqFramed.redactedSecretsCount + resFramed.redactedSecretsCount;
        const warnings = [...reqFramed.injectionWarnings, ...resFramed.injectionWarnings];
        totalInjectionWarnings += warnings.length;

        const audit = buildHeaderAudit(headerMap);
        const missingCount = audit.filter((a) => a.status === "missing").length;
        const assetId = ensureAsset(host, pathStr);

        evidences.push({
          id: `ev-har-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          assetId,
          explorationNodeId: null,
          title: `${req.method ?? "GET"} ${host}${pathStr} (${res?.status ?? 0})`,
          rawRequest: reqFramed.framedText,
          rawResponse: resFramed.framedText,
          analysisSummary: `التُقطت من ملف HAR (${missingCount} ترويسة حماية مفقودة، ${reqFramed.redactedSecretsCount + resFramed.redactedSecretsCount} سر مخفي تلقائياً).`,
          severity: missingCount >= 3 ? "medium" : missingCount >= 1 ? "low" : "info",
          findings: audit.filter((a) => a.status !== "present").map((a) => `${a.header}: ${a.note}`),
          headersAudit: audit,
          remediation: ["راجع ترويسات الحماية المفقودة واضبط سمات ملفات تعريف الارتباط الآمنة."],
          injectionWarning: warnings.length > 0 ? warnings.join(" | ") : "لا توجد مؤشرات حقن موجه.",
          analyzedByModel: "har-passive-parser",
          createdAt: now,
        });
      }
    } catch {
      // fall through to raw HTTP parsing if JSON fails
    }
  }

  // Raw HTTP request/response fallback
  if (evidences.length === 0 && /^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/im.test(trimmed)) {
    const split = trimmed.split(/\n(?=HTTP\/\d)/i);
    const reqPart = split[0] ?? trimmed;
    const resPart = split.slice(1).join("\n") || "HTTP/1.1 200 OK";

    const hostMatch = reqPart.match(/^Host:\s*([^\s:]+)/im);
    const pathMatch = reqPart.match(/^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)/im);
    const host = hostMatch?.[1] ?? defaultHost;
    const pathStr = pathMatch?.[1]?.split("?")[0] ?? "/";

    const headerMap = new Map<string, string>();
    for (const line of resPart.split(/\r?\n/)) {
      const idx = line.indexOf(":");
      if (idx > 0) headerMap.set(line.slice(0, idx).trim().toLowerCase(), line.slice(idx + 1).trim());
    }

    const reqFramed = frameUntrustedToolOutput(reqPart, "http_raw_request");
    const resFramed = frameUntrustedToolOutput(resPart, "http_raw_response");
    totalRedacted += reqFramed.redactedSecretsCount + resFramed.redactedSecretsCount;
    const warnings = [...reqFramed.injectionWarnings, ...resFramed.injectionWarnings];
    totalInjectionWarnings += warnings.length;

    const audit = buildHeaderAudit(headerMap);
    const missingCount = audit.filter((a) => a.status === "missing").length;
    const assetId = ensureAsset(host, pathStr);

    evidences.push({
      id: `ev-http-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      assetId,
      explorationNodeId: null,
      title: `دليل HTTP: ${host}${pathStr}`,
      rawRequest: reqFramed.framedText,
      rawResponse: resFramed.framedText,
      analysisSummary: `استيراد طلب/استجابة HTTP خام (${missingCount} ترويسة حماية مفقودة، ${totalRedacted} سر مخفي).`,
      severity: missingCount >= 3 ? "medium" : missingCount >= 1 ? "low" : "info",
      findings: audit.filter((a) => a.status !== "present").map((a) => `${a.header}: ${a.note}`),
      headersAudit: audit,
      remediation: ["أضف ترويسات الحماية القياسية (HSTS, CSP, X-Content-Type-Options, X-Frame-Options)."],
      injectionWarning: warnings.length > 0 ? warnings.join(" | ") : "لا توجد مؤشرات حقن موجه.",
      analyzedByModel: "http-raw-passive-parser",
      createdAt: now,
    });
  }

  return {
    assets: Array.from(assetsMap.values()),
    evidences,
    redactedSecretsCount: totalRedacted,
    injectionWarningsCount: totalInjectionWarnings,
    summary: `تم استخراج ${evidences.length} دليل طلب/استجابة و${assetsMap.size} أصل مع إخفاء ${totalRedacted} سراً.`,
  };
}

export function exportGuardrailPolicyJson(
  policy: ScopePolicy,
  maxRpmPerTarget: number
): string {
  return JSON.stringify(
    {
      schema: "CONQUER_GUARDRAIL_POLICY_V1",
      exportedAt: new Date().toISOString(),
      compatibleWith: ["ARTEX Go Self-Hosted", "PostgreSQL Policy Store", "CYBER CONQUER 4"],
      engagementName: policy.engagementName,
      scope: {
        allowedTargets: policy.allowedTargets,
        deniedTargets: policy.deniedTargets,
      },
      argvPolicy: {
        blockShellChaining: true,
        allowedCommandPrefixes: policy.allowedCommandPrefixes,
      },
      budgetsAndThrottle: {
        maxTurns: policy.maxTurns,
        tokenBudget: policy.tokenBudget,
        maxRequestsPerMinutePerTarget: maxRpmPerTarget,
      },
      approvals: {
        requireApprovalForMedium: policy.requireApprovalForMedium,
        requireApprovalForAll: policy.requireApprovalForAll,
      },
      promptInjectionGuard: policy.promptInjectionGuard,
    },
    null,
    2
  );
}

export function generatePostgresSchemaSql(): string {
  return `-- ============================================================================
-- CYBER CONQUER 4 — Self-Hosted PostgreSQL Schema (Dual-Graph + Evidence Store)
-- Compatible with Go + Next.js / ARTEX External Bridge & Local Audit Store
-- Safe DDL only: CREATE TABLE IF NOT EXISTS (zero destructive DROP statements)
-- ============================================================================

CREATE TABLE IF NOT EXISTS guardrail_policies (
  id UUID PRIMARY KEY,
  engagement_name TEXT NOT NULL,
  allowed_targets JSONB NOT NULL DEFAULT '[]'::jsonb,
  denied_targets JSONB NOT NULL DEFAULT '[]'::jsonb,
  allowed_command_prefixes JSONB NOT NULL DEFAULT '[]'::jsonb,
  max_turns INTEGER NOT NULL DEFAULT 25,
  token_budget INTEGER NOT NULL DEFAULT 120000,
  max_rpm_per_target INTEGER NOT NULL DEFAULT 30,
  require_approval_for_medium BOOLEAN NOT NULL DEFAULT TRUE,
  require_approval_for_all BOOLEAN NOT NULL DEFAULT TRUE,
  prompt_injection_guard BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  asset_type TEXT NOT NULL,
  value TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  parent_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  metadata TEXT NOT NULL DEFAULT '',
  in_scope BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS explorations (
  id TEXT PRIMARY KEY,
  anchor_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  parent_intent_id TEXT REFERENCES explorations(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  rationale TEXT NOT NULL,
  suggested_check TEXT NOT NULL DEFAULT '',
  risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'blocked', 'completed')),
  guardrail_reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  model_tier TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS http_evidences (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  exploration_node_id TEXT REFERENCES explorations(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  raw_request_redacted TEXT NOT NULL,
  raw_response_redacted TEXT NOT NULL,
  severity TEXT NOT NULL,
  injection_warning TEXT NOT NULL DEFAULT '',
  sha256_digest TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  adapter_id TEXT NOT NULL,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  evidence_id TEXT REFERENCES http_evidences(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  target TEXT NOT NULL,
  severity TEXT NOT NULL,
  cwe TEXT,
  cve TEXT,
  template_id TEXT,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  validation_status TEXT NOT NULL DEFAULT 'pending',
  remediation TEXT NOT NULL DEFAULT '',
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  decision TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_explorations_anchor ON explorations(anchor_asset_id);
CREATE INDEX IF NOT EXISTS idx_http_evidences_asset ON http_evidences(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
`;
}

export function generateGoArtexBridgeSpecJson(): string {
  return JSON.stringify(
    {
      schema: "CONQUER_GO_BRIDGE_CONTRACT_V1",
      localDefaultEndpoint: "http://127.0.0.1:8787",
      endpoints: [
        { method: "GET", path: "/health", purpose: "Readiness probe used by CYBER CONQUER 4 bootstrap service" },
        { method: "GET", path: "/api/v1/assets", purpose: "Sync shared Asset Graph nodes" },
        { method: "GET", path: "/api/v1/explorations", purpose: "Sync per-task Exploration Graph intents linked by anchorAssetId" },
        { method: "POST", path: "/api/v1/policy/sync", purpose: "Push CONQUER_GUARDRAIL_POLICY_V1 JSON (scope, argv prefixes, budgets, RPM)" },
        { method: "POST", path: "/api/v1/findings/dedup", purpose: "Submit SHA-256 deduplicated findings referencing http_evidences.id" },
      ],
      llmBackendsSupported: [
        "Google Gemini (GEMINI_API_KEY)",
        "Anthropic Claude (ANTHROPIC_API_KEY)",
        "OpenAI-Compatible (OPENAI_API_KEY / CUSTOM_LLM_ENDPOINT)",
        "Ollama Local Air-Gapped (127.0.0.1:11434)",
      ],
      securityGuarantees: [
        "All secrets stripped before storage and LLM dispatch",
        "All external tool output wrapped in <untrusted_tool_output>",
        "Fail-closed scope/deny evaluation before any worker dispatch",
      ],
    },
    null,
    2
  );
}

