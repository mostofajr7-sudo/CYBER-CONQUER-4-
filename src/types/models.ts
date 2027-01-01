export type ModelProviderId =
  | "local_v4"
  | "gemini"
  | "claude"
  | "openai"
  | "custom";

export type BrainSelectionId = ModelProviderId | "auto_router" | "ai_council";

export type ProviderHealthStatus =
  | "configured"
  | "missing_key"
  | "local_only"
  | "unreachable";

export interface ModelCapabilityEntry {
  id: ModelProviderId;
  name: string;
  vendor: string;
  modelTag: string;
  tier: "local" | "cloud";
  privacyTier: "air_gapped" | "external_gated";
  maxContextLabel: string;
  strengths: string[];
  limitations: string;
  costPer1kInputUsd: number;
  costPer1kOutputUsd: number;
  envVarName?: string;
}

export interface ProviderPolicy {
  id: ModelProviderId;
  enabled: boolean;
  allowWorkspaceContext: boolean;
  allowFileUploads: boolean;
  requireConsentPerRequest: boolean;
  monthlyBudgetUsd: number;
  monthlyRequestCap: number;
  priorityOrder: number;
}

export interface ProviderHealthSnapshot {
  id: ModelProviderId;
  status: ProviderHealthStatus;
  detail: string;
  checkedAt: string;
  envVarName?: string;
  modelTag: string;
}

export interface ModelUsageEntry {
  id: string;
  providerId: ModelProviderId;
  modelUsed: string;
  mode: "chat" | "router" | "council" | "fallback";
  estInputTokens: number;
  estOutputTokens: number;
  estCostUsd: number;
  latencyMs: number;
  fallbackFrom?: ModelProviderId;
  timestamp: string;
}

export interface CouncilMemberResponse {
  providerId: ModelProviderId;
  roleTitle: string;
  modelUsed: string;
  answer: string;
  latencyMs: number;
  citations: string[];
  status: "ok" | "skipped" | "error";
  note?: string;
}

export interface CouncilSynthesisResult {
  id: string;
  prompt: string;
  timestamp: string;
  modeLabel: "multi_provider" | "gemini_role_council";
  modeNotice: string;
  responses: CouncilMemberResponse[];
  agreements: string[];
  disagreements: string[];
  unresolved: string[];
  finalNote: string;
  consensusWarning: string;
}

export interface CustomProviderMeta {
  displayName: string;
  endpointHostNote: string;
  modelLabel: string;
}

export const MODEL_CAPABILITY_REGISTRY: ModelCapabilityEntry[] = [
  {
    id: "local_v4",
    name: "CONQUER V4 Local",
    vendor: "Local Ollama / Air-Gapped",
    modelTag: "conquer4-v4",
    tier: "local",
    privacyTier: "air_gapped",
    maxContextLabel: "32K (حسب العتاد)",
    strengths: [
      "عمل كامل دون إنترنت أو إرسال بيانات للخارج",
      "حوكمة محلية مباشرة فوق ملفات المختبر",
      "تنسيق نتائج مجلس الذكاء محلياً",
    ],
    limitations:
      "يحتاج تثبيت Ollama وتشغيل حزمة V4 Deep محلياً على جهاز كالي أو ويندوز؛ غير متصل مباشرة بهذه المعاينة السحابية.",
    costPer1kInputUsd: 0,
    costPer1kOutputUsd: 0,
  },
  {
    id: "gemini",
    name: "Gemini",
    vendor: "Google Provider",
    modelTag: "gemini-helium / gemini-4-hydrogen",
    tier: "cloud",
    privacyTier: "external_gated",
    maxContextLabel: "1M Tokens",
    strengths: [
      "تدفق فوري وتحليل متعمق متعدد الخطوات",
      "دعم ممتاز للعربية والإنجليزية ومراجعة السجلات",
      "مهيأ حياً عبر الخادم في هذه المعاينة",
    ],
    limitations: "يتطلب موافقة خصوصية قبل إرسال أي ملفات أو سياق حساس خارجياً.",
    costPer1kInputUsd: 0.0005,
    costPer1kOutputUsd: 0.0015,
    envVarName: "GEMINI_API_KEY",
  },
  {
    id: "claude",
    name: "Claude",
    vendor: "Anthropic Provider",
    modelTag: "claude-sonnet-4-20250514",
    tier: "cloud",
    privacyTier: "external_gated",
    maxContextLabel: "200K Tokens",
    strengths: [
      "قوي في مراجعة الأكواد البرمجية وتحليل الثغرات",
      "صياغة تقارير أمنية دقيقة ومنظمة",
      "مقارنة وجهات النظر ضمن مجلس الذكاء",
    ],
    limitations: "اختياري — يتطلب ضبط ANTHROPIC_API_KEY في متغيرات بيئة الخادم.",
    costPer1kInputUsd: 0.003,
    costPer1kOutputUsd: 0.015,
    envVarName: "ANTHROPIC_API_KEY",
  },
  {
    id: "openai",
    name: "OpenAI",
    vendor: "OpenAI Provider",
    modelTag: "gpt-4o-mini",
    tier: "cloud",
    privacyTier: "external_gated",
    maxContextLabel: "128K Tokens",
    strengths: [
      "تلخيص سريع واستخراج منظم للأفكار والخطط",
      "تنوع جيد في المقارنة عند تفعيل AI Council",
      "تحليل مقتضيات الامتثال والحوكمة",
    ],
    limitations: "اختياري — يتطلب ضبط OPENAI_API_KEY في متغيرات بيئة الخادم.",
    costPer1kInputUsd: 0.00015,
    costPer1kOutputUsd: 0.0006,
    envVarName: "OPENAI_API_KEY",
  },
  {
    id: "custom",
    name: "Custom Model",
    vendor: "Custom HTTPS Provider",
    modelTag: "OpenAI-compatible",
    tier: "cloud",
    privacyTier: "external_gated",
    maxContextLabel: "حسب المزود",
    strengths: [
      "مرونة ربط أي بوابة متوافقة مع OpenAI Chat API",
      "فحص HTTPS ومنع العناوين الداخلية تلقائياً",
      "مناسب لبوابات الشركات الخاصة",
    ],
    limitations:
      "اختياري — يتطلب ضبط CUSTOM_LLM_ENDPOINT وCUSTOM_LLM_API_KEY على الخادم.",
    costPer1kInputUsd: 0.001,
    costPer1kOutputUsd: 0.002,
    envVarName: "CUSTOM_LLM_API_KEY",
  },
];

export function createDefaultProviderPolicies(): ProviderPolicy[] {
  return [
    {
      id: "local_v4",
      enabled: true,
      allowWorkspaceContext: true,
      allowFileUploads: true,
      requireConsentPerRequest: false,
      monthlyBudgetUsd: 0,
      monthlyRequestCap: 10000,
      priorityOrder: 1,
    },
    {
      id: "gemini",
      enabled: true,
      allowWorkspaceContext: true,
      allowFileUploads: true,
      requireConsentPerRequest: true,
      monthlyBudgetUsd: 25,
      monthlyRequestCap: 1500,
      priorityOrder: 2,
    },
    {
      id: "claude",
      enabled: true,
      allowWorkspaceContext: false,
      allowFileUploads: false,
      requireConsentPerRequest: true,
      monthlyBudgetUsd: 40,
      monthlyRequestCap: 600,
      priorityOrder: 3,
    },
    {
      id: "openai",
      enabled: true,
      allowWorkspaceContext: false,
      allowFileUploads: false,
      requireConsentPerRequest: true,
      monthlyBudgetUsd: 30,
      monthlyRequestCap: 1000,
      priorityOrder: 4,
    },
    {
      id: "custom",
      enabled: false,
      allowWorkspaceContext: false,
      allowFileUploads: false,
      requireConsentPerRequest: true,
      monthlyBudgetUsd: 20,
      monthlyRequestCap: 500,
      priorityOrder: 5,
    },
  ];
}
