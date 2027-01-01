export const SUPPORTED_CODE_LANGUAGES = [
  "Python",
  "C",
  "C++",
  "Java",
  "JavaScript",
  "TypeScript",
  "Go",
  "Rust",
  "PHP",
  "C#",
  "Kotlin",
  "Ruby",
  "Bash",
] as const;

export type CodeLanguage = (typeof SUPPORTED_CODE_LANGUAGES)[number];

export const CONQUER_V4_INFO = {
  version: "CONQUER4 V4 Deep",
  baseModel: "Qwen2.5-1.5B-Instruct (QLoRA)",
  ggufFile: "conquer-v4-deep.Q4_K_M.gguf",
  sizeGb: "0.918 GB",
  sha256: "f3396c4d7498a5f21ddc110eff31694181f4b6c56ef6579e4f3710077104e3b5",
  ollamaModelName: "conquer4-v4",
  preserveLegacyModel: "conquer:latest",
  datasetSamples: "36,831",
  datasetDate: "2026-12-18",
  unitTestsNote: "116 اختباراً للنظام الأساسي + 21 اختباراً لجسر Ollama (وفق التحديث السابق)",
  founder: "MOSTOFAJR7 — Mostafa Mohamed",
  slogan: "INTELLIGENCE. ANALYSIS. DEFENSE.",
} as const;

export interface ParsedYamlScope {
  engagement: string;
  authorizedBy: string;
  validFrom: string;
  validUntil: string;
  workingHours: string; // e.g. "08:00-22:00"
  allowedTargets: string[];
  deniedTargets: string[];
  allowedCommandPrefixes: string[];
  blockShellChaining: boolean;
  parseErrors: string[];
}

export interface ScopeCheckResult {
  allowed: boolean;
  decision: "allow" | "deny";
  reason: string;
  extractedTargets: string[];
  checks: Array<{
    rule: string;
    passed: boolean;
    detail: string;
  }>;
  timestamp: string;
}

export interface NmapPortRecord {
  port: number;
  protocol: "tcp" | "udp";
  state: string;
  service: string;
  version: string;
  riskLevel: "low" | "medium" | "high";
  riskNote: string;
}

export interface NmapHostRecord {
  id: string;
  ip: string;
  hostname: string;
  status: string;
  osGuess: string;
  ports: NmapPortRecord[];
  highestRisk: "low" | "medium" | "high";
}

export interface CodeFinding {
  line: number;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: "confirmed" | "potential";
  issue: string;
  impact: string;
  remediation: string;
  cweId: string;
  mitreId: string;
  suggestedPatch?: string;
}

export interface CodeReviewRecord {
  id: string;
  title: string;
  language: CodeLanguage;
  code: string;
  summary: string;
  findings: CodeFinding[];
  redactedCount: number;
  modelUsed: string;
  analysisMode?: "gemini_api" | "deterministic_fallback";
  createdAt: string;
}

export interface ExtractedIoc {
  type: "ip" | "domain" | "url" | "hash" | "email";
  value: string;
}

export interface ThreatAnalysisRecord {
  id: string;
  title: string;
  sourceType: "logs" | "behavior" | "malware_static" | "alert";
  rawInput: string;
  summary: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: "high" | "medium" | "low";
  classification: string;
  iocs: ExtractedIoc[];
  mitreMappings: Array<{ id: string; tactic: string; name: string; reason: string }>;
  recommendations: string[];
  modelUsed: string;
  createdAt: string;
}

export interface NormalizedLogEntry {
  id: string;
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR" | "ALERT";
  source: string;
  eventType: string;
  message: string;
  anomaly: boolean;
}

export interface CustodyItem {
  id: string;
  evidenceName: string;
  source: string;
  receivedAt: string;
  collector: string;
  sha256: string;
  byteLength: number;
  integrityStatus: "verified" | "tampered";
  notes: string;
  contentPreview: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor:
    | "scope_checker"
    | "parser"
    | "orchestrator"
    | "planner"
    | "worker"
    | "forensics"
    | "human"
    | "system";
  action: string;
  decision: "allow" | "deny" | "warn" | "info" | "error";
  target: string;
  detail: string;
  source: string;
}

export interface OrchestratorTrace {
  id: string;
  prompt: string;
  intent: string;
  targetEngine: string;
  secondaryEngines: string[];
  scopeAllowed: boolean;
  scopeReason: string;
  reasoning: string;
  nextStep: string;
  requiresHumanApproval: boolean;
  timestamp: string;
}

export type ComponentLifecycleStatus =
  | "IMPLEMENTED"
  | "TESTED"
  | "VERIFIED"
  | "INTEGRATED"
  | "PLANNED"
  | "PROPOSED"
  | "BLOCKED";

export interface ComponentStatusItem {
  id: string;
  name: string;
  layer: string;
  version: string;
  status: ComponentLifecycleStatus;
  scopeNote: string;
  modules: string;
  knownIssues: string;
  nextStep: string;
}

export interface KnowledgeBaseEntry {
  id: string;
  category: "MITRE" | "CWE" | "OWASP" | "CVSS" | "NIST";
  code: string;
  titleAr: string;
  titleEn: string;
  summary: string;
  mitigation: string;
  source: string;
  version: string;
  updatedAt: string;
}

export interface PluginManifestItem {
  id: string;
  name: string;
  version: string;
  description: string;
  permissions: string[];
  inputSchema: string;
  outputSchema: string;
  resourceLimit: string;
  auditEnabled: boolean;
  healthStatus: "active" | "ready" | "planned";
}

export interface CorrelationEdge {
  id: string;
  assetKey: string;
  sources: Array<{
    engine: string;
    label: string;
    severity: string;
    refId: string;
  }>;
  relationNote: string;
  contradictionFlag: boolean;
  caveat: string;
}
