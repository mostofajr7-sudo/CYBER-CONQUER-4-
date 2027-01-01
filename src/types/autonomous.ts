export type AutonomousEngineId =
  | "nmap"
  | "web"
  | "code"
  | "threat"
  | "logs"
  | "artex";

export type AutonomousEngineStatus =
  | "completed"
  | "partial"
  | "skipped"
  | "failed";

export type AutonomousSeverity = "critical" | "high" | "medium" | "low" | "info";

export type AutonomousValidationStatus =
  | "ai_hypothesis_pending"
  | "potential"
  | "confirmed"
  | "false_positive";

export type RetestStatus =
  | "pending"
  | "retest_needed"
  | "remediated"
  | "risk_accepted";

export interface AutonomousEngineResult {
  engineId: AutonomousEngineId;
  label: string;
  labelAr: string;
  status: AutonomousEngineStatus;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  summary: string;
  evidenceCount: number;
  reason?: string;
}

export interface AutonomousFinding {
  id: string;
  sourceEngine: AutonomousEngineId;
  mergedSources: AutonomousEngineId[];
  isAiInference: boolean;
  title: string;
  target: string;
  severity: AutonomousSeverity;
  cwe?: string;
  cve?: string;
  cvss?: number;
  mitre?: string;
  evidence: string;
  timestamp: string;
  sha256: string;
  validationStatus: AutonomousValidationStatus;
  retestStatus: RetestStatus;
  reviewerNote: string;
  remediation: string;
}

export interface CrossEngineLink {
  id: string;
  title: string;
  target: string;
  engines: AutonomousEngineId[];
  evidenceRefs: string[];
  knowledgeRef: string;
  relationSummary: string;
  disclaimer: string;
}

export interface AutonomousAsset {
  value: string;
  kind: "ip" | "domain" | "url" | "service";
  source: string;
  detail: string;
}

export interface AutonomousRunRecord {
  id: string;
  title: string;
  target: string;
  authorizationRef: string;
  writtenAuthConfirmed: boolean;
  externalCheckApproved: boolean;
  scopeDecision: "allow" | "deny";
  scopeReason: string;
  createdAt: string;
  completedAt: string;
  enabledEngines: AutonomousEngineId[];
  engines: AutonomousEngineResult[];
  assetsDiscovered: AutonomousAsset[];
  findings: AutonomousFinding[];
  crossEngineLinks: CrossEngineLink[];
  reportLanguage: "ar" | "en";
}

export interface PassiveCheckResponse {
  checkedAt: string;
  targetUrl: string;
  finalUrl: string;
  statusCode: number;
  serverBanner: string;
  httpsEnforced: boolean;
  headers: Record<string, string>;
  missingSecurityHeaders: Array<{
    header: string;
    severity: AutonomousSeverity;
    cwe: string;
    remediation: string;
  }>;
  error?: string;
}
