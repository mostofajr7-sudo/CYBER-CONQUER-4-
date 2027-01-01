import type { ComponentLifecycleStatus, NmapHostRecord } from "./conquer";

export interface EngagementRecord {
  id: string;
  name: string;
  reference: string;
  owner: string;
  scopeSummary: string;
  status: "active" | "paused" | "completed";
  createdAt: string;
}

export interface VulnRecord {
  cveId: string;
  vendor: string;
  product: string;
  title: string;
  description: string;
  dateAdded: string;
  dueDate: string;
  requiredAction: string;
  knownRansomware: string;
  source: "CISA KEV" | "NVD" | "OSV" | "GHSA" | "Manual";
}

export interface WatchlistItem {
  id: string;
  cveId: string;
  product: string;
  assetMatch: string;
  priority: "critical" | "high" | "medium" | "low";
  status: "watching" | "investigating" | "remediated" | "accepted";
  notes: string;
  addedAt: string;
}

export type FindingValidationStatus =
  | "pending"
  | "confirmed"
  | "false_positive"
  | "mitigated"
  | "retest_passed";

export interface ValidatedFinding {
  id: string;
  title: string;
  sourceEngine:
    | "Nmap"
    | "HTTP"
    | "Code"
    | "Threat"
    | "CVE"
    | "Drift"
    | "Manual";
  assetRef: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  priorityScore: number; // deterministic 1..100
  status: FindingValidationStatus;
  evidenceSummary: string;
  falsePositiveReason: string;
  remediationPlan: string;
  retestNote: string;
  aiAssessment: string;
  updatedAt: string;
}

export interface QueueTask {
  id: string;
  title: string;
  engine: string;
  target: string;
  status: "queued" | "running" | "done" | "paused" | "stopped";
  requiresApproval: boolean;
  createdAt: string;
  note: string;
}

export interface SecurityBaseline {
  id: string;
  name: string;
  capturedAt: string;
  hosts: NmapHostRecord[];
}

export interface BaselineDriftItem {
  id: string;
  hostIp: string;
  type: "added_host" | "removed_host" | "added_port" | "removed_port" | "version_changed";
  severity: "high" | "medium" | "low";
  detail: string;
}

export interface HealthSnapshot {
  checkedAt: string;
  serverStatus: "online" | "error";
  uptimeSec: number;
  nodeVersion: string;
  memoryRssMb: number;
  geminiConfigured: boolean;
  kevFeedReachable: boolean;
  kevFeedCount: number;
  note: string;
}

export interface CatalogCapabilityItem {
  num: number;
  name: string;
  layer: string;
  status: ComponentLifecycleStatus;
  location: string;
  note: string;
}

export interface ToolRegistryItem {
  id: string;
  name: string;
  category: string;
  allowedPrefix: string;
  riskMode: "read-only" | "scoped" | "local-only";
  requiresApproval: boolean;
  description: string;
}

export interface ModelRouteRule {
  taskType: string;
  primaryModel: string;
  thinkingLevel: "low" | "medium" | "high";
  localFallback: string;
  rationale: string;
}

export interface EncryptedBackupEnvelope {
  format: "CYBER_CONQUER4_VAULT_V1";
  algorithm: "AES-GCM-256";
  kdf: "PBKDF2-SHA256";
  iterations: number;
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
  plaintextSha256: string;
  createdAt: string;
}
