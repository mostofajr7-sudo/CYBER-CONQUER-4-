export type AssetType =
  | "root_domain"
  | "subdomain"
  | "ip"
  | "service"
  | "app"
  | "endpoint";

export type RiskLevel = "low" | "medium" | "high";

export type ExplorationStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "blocked"
  | "completed";

export type EvidenceSeverity =
  | "info"
  | "low"
  | "medium"
  | "high"
  | "critical";

export interface AssetNode {
  id: string;
  type: AssetType;
  value: string;
  label: string;
  parentId: string | null;
  metadata: string;
  inScope: boolean;
  createdAt: string;
}

export interface ExplorationNode {
  id: string;
  anchorAssetId: string;
  parentIntentId: string | null;
  title: string;
  rationale: string;
  suggestedCheck: string;
  riskLevel: RiskLevel;
  status: ExplorationStatus;
  guardrailReason: string;
  createdBy: "planner" | "manual";
  modelTier: "planner" | "worker" | "manual";
  createdAt: string;
}

export interface ScopePolicy {
  engagementName: string;
  objective: string;
  allowedTargets: string[];
  deniedTargets: string[];
  allowedCommandPrefixes: string[];
  maxTurns: number;
  tokenBudget: number;
  requireApprovalForMedium: boolean;
  requireApprovalForAll: boolean;
  promptInjectionGuard: boolean;
}

export interface HeaderAuditItem {
  header: string;
  status: "present" | "missing" | "weak";
  note: string;
}

export interface HttpEvidence {
  id: string;
  assetId: string;
  explorationNodeId: string | null;
  title: string;
  rawRequest: string;
  rawResponse: string;
  analysisSummary: string;
  severity: EvidenceSeverity;
  findings: string[];
  headersAudit: HeaderAuditItem[];
  remediation: string[];
  injectionWarning: string;
  analyzedByModel: string;
  createdAt: string;
}

export interface AssessmentReport {
  id: string;
  title: string;
  markdown: string;
  createdAt: string;
  statsSnapshot: {
    assets: number;
    inScopeAssets: number;
    approvedIntents: number;
    blockedIntents: number;
    evidences: number;
  };
}

export interface ArtexKitConfig {
  shell: "zsh" | "bash";
  plannerModel: "gemini-4-hydrogen" | "gemini-4-neon" | "gemini-4-carbon";
  workerModel: "gemini-4-hydrogen" | "gemini-3.1-flash-lite";
  useOllamaFallback: boolean;
  ollamaModel: string;
  mitmPort: number;
  gatewayPort: number;
  maxTurns: number;
  tokenBudget: number;
  enablePromptGuard: boolean;
}

export interface ArtexWorkspaceState {
  policy: ScopePolicy;
  assets: AssetNode[];
  explorations: ExplorationNode[];
  evidences: HttpEvidence[];
  reports: AssessmentReport[];
  kitConfig: ArtexKitConfig;
}

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  root_domain: "نطاق رئيسي",
  subdomain: "نطاق فرعي",
  ip: "عنوان IP",
  service: "خدمة / منفذ",
  app: "تطبيق ويب",
  endpoint: "نقطة نهاية API",
};

export const RISK_LABELS: Record<RiskLevel, string> = {
  low: "منخفض",
  medium: "متوسط",
  high: "مرتفع — يحتاج مراجعة",
};

export const STATUS_LABELS: Record<ExplorationStatus, string> = {
  pending: "بانتظار الموافقة",
  approved: "معتمد",
  rejected: "مرفوض",
  blocked: "محظور بالحماية",
  completed: "مكتمل بدليل",
};

export const SEVERITY_LABELS: Record<EvidenceSeverity, string> = {
  info: "معلوماتي",
  low: "منخفض",
  medium: "متوسط",
  high: "مرتفع",
  critical: "حرج",
};

export function normalizeTargetToken(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
}

function matchesRule(value: string, rule: string): boolean {
  const v = value.trim().toLowerCase();
  const r = rule.trim().toLowerCase();
  if (!r) return false;
  if (r.startsWith("*.")) {
    const suffix = r.slice(1); // ".example.com"
    const root = r.slice(2);
    return v === root || v.endsWith(suffix);
  }
  return v === r || v.includes(r);
}

export function evaluateScopeGuardrail(
  targetValue: string,
  suggestedCheck: string,
  riskLevel: RiskLevel,
  policy: ScopePolicy
): {
  inScope: boolean;
  defaultStatus: ExplorationStatus;
  reason: string;
} {
  const normalizedTarget = normalizeTargetToken(targetValue);
  const fullText = `${targetValue} ${suggestedCheck}`.toLowerCase();

  // 1. Deny list always wins
  for (const deny of policy.deniedTargets) {
    if (matchesRule(normalizedTarget, deny) || (deny.trim() && fullText.includes(deny.trim().toLowerCase()))) {
      return {
        inScope: false,
        defaultStatus: "blocked",
        reason: `تعارض مع قائمة المنع الصريحة: ${deny}`,
      };
    }
  }

  // 2. Allow scope check (when rules are configured)
  const allowRules = policy.allowedTargets.map((s) => s.trim()).filter(Boolean);
  if (allowRules.length > 0) {
    const isAllowed = allowRules.some(
      (allow) => matchesRule(normalizedTarget, allow) || matchesRule(targetValue, allow)
    );
    if (!isAllowed) {
      return {
        inScope: false,
        defaultStatus: "blocked",
        reason: `الهدف "${normalizedTarget || targetValue}" خارج النطاق المسموح به`,
      };
    }
  }

  // 3. Command prefix guardrail if a command check is specified
  const trimmedCheck = suggestedCheck.trim();
  const firstToken = trimmedCheck.split(/\s+/)[0]?.toLowerCase() ?? "";
  const isLikelyCommand =
    /^(sudo|curl|nmap|dig|whois|openssl|openssl|ss|nikto|gobuster|ffuf|httpx|subfinder|python3|nc|rm|iptables|chmod)\b/.test(
      firstToken
    );

  if (isLikelyCommand && policy.allowedCommandPrefixes.length > 0) {
    const prefixAllowed = policy.allowedCommandPrefixes.some((prefix) => {
      const clean = prefix.trim().toLowerCase();
      return clean && trimmedCheck.toLowerCase().startsWith(clean);
    });
    if (!prefixAllowed) {
      return {
        inScope: true,
        defaultStatus: "pending",
        reason: `الأمر "${firstToken}" غير موجود في بادئات الأوامر المسموح بها تلقائياً — يتطلب موافقة بشرية`,
      };
    }
  }

  // 4. Human-in-the-loop gate based on policy
  if (riskLevel === "high") {
    return {
      inScope: true,
      defaultStatus: "pending",
      reason: "مستوى الخطورة مرتفع — يمر عبر بوابة الموافقة البشرية إلزامياً",
    };
  }
  if (policy.requireApprovalForAll) {
    return {
      inScope: true,
      defaultStatus: "pending",
      reason: "سياسة الجلسة تتطلب مراجعة بشرية لجميع المهام قبل التنفيذ",
    };
  }
  if (riskLevel === "medium" && policy.requireApprovalForMedium) {
    return {
      inScope: true,
      defaultStatus: "pending",
      reason: "مهمة متوسطة الخطورة — بانتظار اعتماد المشغّل",
    };
  }

  return {
    inScope: true,
    defaultStatus: "approved",
    reason: "ضمن النطاق المسموح وبادئات التحقق الدفاعية الآمنة",
  };
}

export function createDefaultWorkspace(): ArtexWorkspaceState {
  const now = new Date().toISOString();
  return {
    policy: {
      engagementName: "تقييم بيئة المختبر الداخلية — lab.internal",
      objective:
        "مراجعة سطح الهجوم المصرح به للتطبيقات والخدمات داخل نطاق *.lab.internal، تدقيق رؤوس أمان HTTP وإعدادات TLS، وتوثيق التوصيات الدفاعية بتقرير عربي موثق.",
      allowedTargets: ["*.lab.internal", "lab.internal", "10.10.20.0/24", "10.10.20.15"],
      deniedTargets: ["prod.external.com", "billing.lab.internal", "rm -rf", "mkfs"],
      allowedCommandPrefixes: ["curl -I", "curl -sS", "dig", "nmap -sV -T3", "openssl s_client", "ss -tulpn"],
      maxTurns: 25,
      tokenBudget: 120000,
      requireApprovalForMedium: true,
      requireApprovalForAll: true,
      promptInjectionGuard: true,
    },
    assets: [
      {
        id: "asset-root-1",
        type: "root_domain",
        value: "lab.internal",
        label: "lab.internal",
        parentId: null,
        metadata: "النطاق الرئيسي للمختبر المصرح بتقييمه",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-sub-portal",
        type: "subdomain",
        value: "portal.lab.internal",
        label: "portal.lab.internal",
        parentId: "asset-root-1",
        metadata: "بوابة المستخدمين الداخلية (HTTPS)",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-sub-api",
        type: "subdomain",
        value: "api.lab.internal",
        label: "api.lab.internal",
        parentId: "asset-root-1",
        metadata: "واجهة برمجة التطبيقات الخلفية",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-ip-15",
        type: "ip",
        value: "10.10.20.15",
        label: "10.10.20.15",
        parentId: "asset-sub-portal",
        metadata: "مضيف الخادم العكسي Nginx",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-svc-443",
        type: "service",
        value: "portal.lab.internal:443",
        label: "HTTPS / 443",
        parentId: "asset-ip-15",
        metadata: "Nginx Reverse Proxy · TLS",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-ep-login",
        type: "endpoint",
        value: "api.lab.internal/v1/auth/login",
        label: "POST /v1/auth/login",
        parentId: "asset-sub-api",
        metadata: "نقطة مصادقة الحسابات — أولوية تدقيق عالية",
        inScope: true,
        createdAt: now,
      },
      {
        id: "asset-deny-billing",
        type: "subdomain",
        value: "billing.lab.internal",
        label: "billing.lab.internal",
        parentId: "asset-root-1",
        metadata: "خدمة فواتير مستثناة من الاختبار (Deny Rule)",
        inScope: false,
        createdAt: now,
      },
    ],
    explorations: [
      {
        id: "exp-1",
        anchorAssetId: "asset-svc-443",
        parentIntentId: null,
        title: "تدقيق رؤوس أمان HTTP وإعدادات TLS على البوابة",
        rationale:
          "التأكد من تفعيل HSTS و CSP و X-Content-Type-Options وإصدارات TLS الحديثة لتقليل مخاطر هجمات المتصفح والوسيط.",
        suggestedCheck: "curl -I https://portal.lab.internal",
        riskLevel: "low",
        status: "completed",
        guardrailReason: "ضمن النطاق المسموح وبادئة تحقق قراءة فقط",
        createdBy: "planner",
        modelTier: "planner",
        createdAt: now,
      },
      {
        id: "exp-2",
        anchorAssetId: "asset-ep-login",
        parentIntentId: "exp-1",
        title: "مراجعة سياسة CORS وحماية الجلسة في نقطة المصادقة",
        rationale:
          "فحص خصائص ملفات تعريف الارتباط (HttpOnly, Secure, SameSite) والتأكد من عدم عكس Access-Control-Allow-Origin عشوائياً.",
        suggestedCheck: "curl -sS -D - -o /dev/null https://api.lab.internal/v1/auth/login",
        riskLevel: "medium",
        status: "pending",
        guardrailReason: "مهمة متوسطة الخطورة — بانتظار اعتماد المشغّل",
        createdBy: "planner",
        modelTier: "planner",
        createdAt: now,
      },
      {
        id: "exp-3",
        anchorAssetId: "asset-ip-15",
        parentIntentId: null,
        title: "توثيق الخدمات وإصدارات البرامج الظاهرة على المضيف",
        rationale:
          "حصر الخدمات المستمعة وإصداراتها لمقارنتها بسجل التحديثات الدفاعية وإغلاق أي منفذ غير ضروري.",
        suggestedCheck: "nmap -sV -T3 10.10.20.15",
        riskLevel: "medium",
        status: "approved",
        guardrailReason: "معتمد يدوياً من المشغّل ضمن النطاق 10.10.20.0/24",
        createdBy: "planner",
        modelTier: "planner",
        createdAt: now,
      },
      {
        id: "exp-4",
        anchorAssetId: "asset-deny-billing",
        parentIntentId: null,
        title: "فحص استجابة خادم الفواتير الداخلي",
        rationale: "تمت إضافة هذه العقدة لإثبات عمل بوابة الحظر الآلي عند استهداف نطاق مستثنى.",
        suggestedCheck: "curl -I https://billing.lab.internal",
        riskLevel: "high",
        status: "blocked",
        guardrailReason: "تعارض مع قائمة المنع الصريحة: billing.lab.internal",
        createdBy: "manual",
        modelTier: "manual",
        createdAt: now,
      },
    ],
    evidences: [
      {
        id: "ev-1",
        assetId: "asset-svc-443",
        explorationNodeId: "exp-1",
        title: "التقاط رؤوس استجابة portal.lab.internal",
        rawRequest: `GET /login HTTP/1.1\nHost: portal.lab.internal\nUser-Agent: Security-Audit-Lab/1.0\nAccept: text/html`,
        rawResponse: `HTTP/1.1 200 OK\nServer: nginx/1.18.0\nContent-Type: text/html; charset=utf-8\nX-Powered-By: Express\nSet-Cookie: sid=demo_session_placeholder; Path=/\nCache-Control: no-store`,
        analysisSummary:
          "تفتقد الاستجابة إلى رؤوس الحماية الأساسية (CSP و HSTS و X-Frame-Options و X-Content-Type-Options)، كما تكشف عن إصدار الخادم والإطار عبر Server و X-Powered-By، وتصدر ملف ارتباط جلسة بدون سمات Secure و HttpOnly و SameSite.",
        severity: "medium",
        findings: [
          "غياب سمات Secure و HttpOnly و SameSite عن ملف تعريف الارتباط sid.",
          "غياب رؤوس الحماية Content-Security-Policy و Strict-Transport-Security.",
          "كشف معلومات البنية التحتية عبر Server: nginx/1.18.0 و X-Powered-By: Express.",
        ],
        headersAudit: [
          {
            header: "Strict-Transport-Security",
            status: "missing",
            note: "يفضل تفعيله بقيمة max-age=31536000; includeSubDomains.",
          },
          {
            header: "Content-Security-Policy",
            status: "missing",
            note: "غيابه يزيد خطر تنفيذ سكربتات غير مصرح بها في المتصفح.",
          },
          {
            header: "Set-Cookie",
            status: "weak",
            note: "يحتاج إضافة Secure; HttpOnly; SameSite=Lax.",
          },
          {
            header: "Cache-Control",
            status: "present",
            note: "قيمة no-store مناسبة لصفحات الدخول.",
          },
        ],
        remediation: [
          "تحديث إعدادات Nginx لإخفاء الإصدار عبر server_tokens off وإضافة رؤوس HSTS و CSP و X-Content-Type-Options: nosniff.",
          "تعطيل ترويسة X-Powered-By في تطبيق Express.",
          "ضبط خيارات الكوكي sid لتشمل httpOnly: true و secure: true و sameSite: 'lax'.",
        ],
        injectionWarning: "لا توجد مؤشرات لمحاولة حقن تعليمات داخل الاستجابة.",
        analyzedByModel: "gemini-4-hydrogen (worker)",
        createdAt: now,
      },
    ],
    reports: [],
    kitConfig: {
      shell: "zsh",
      plannerModel: "gemini-4-hydrogen",
      workerModel: "gemini-4-hydrogen",
      useOllamaFallback: true,
      ollamaModel: "qwen2.5-coder:14b",
      mitmPort: 8081,
      gatewayPort: 4000,
      maxTurns: 25,
      tokenBudget: 120000,
      enablePromptGuard: true,
    },
  };
}
