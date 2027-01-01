import type {
  BrainSelectionId,
  CouncilSynthesisResult,
  ModelProviderId,
} from "./models";

export type ChatProfileId =
  | "general"
  | "vuln_analyst"
  | "code_reviewer"
  | "threat_hunter"
  | "incident_responder"
  | "executive";

export interface ChatProfileDef {
  id: ChatProfileId;
  labelAr: string;
  labelEn: string;
  systemFocus: string;
  thinkingLevel: "low" | "medium" | "high";
}

export const CHAT_PROFILES: ChatProfileDef[] = [
  {
    id: "general",
    labelAr: "مساعد CYBER CONQUER",
    labelEn: "CONQUER Core",
    systemFocus:
      "أنت مساعد CYBER CONQUER 4 الدفاعي المطور بواسطة MOSTOFAJR7 (Mostafa Mohamed). أجب بوضوح وموضوعية باللغة العربية أو الإنجليزية وفق لغة المستخدم، والتزم بالأدلة المتاحة فقط.",
    thinkingLevel: "low",
  },
  {
    id: "vuln_analyst",
    labelAr: "محلل ثغرات",
    labelEn: "Vulnerability Analyst",
    systemFocus:
      "ركز على تفسير ثغرات CVE وCWE وإجراءات التحقق الدفاعي غير التدميرية وخطة التخفيف والتحديث استناداً إلى سياق KEV وWatchlist.",
    thinkingLevel: "low",
  },
  {
    id: "code_reviewer",
    labelAr: "مراجع أكواد",
    labelEn: "Code Reviewer",
    systemFocus:
      "ركز على مراجعة الكود الأمنية وربط الملاحظات بالسطر وCWE وخطوات الإصلاح الآمنة بدون توليد استغلالات.",
    thinkingLevel: "high",
  },
  {
    id: "threat_hunter",
    labelAr: "صائد تهديدات",
    labelEn: "Threat Hunter",
    systemFocus:
      "ركز على تحليل السلوكيات المشبوهة ومؤشرات IOCs وربط MITRE ATT&CK واقتراح قواعد رصد واحتواء دفاعية.",
    thinkingLevel: "low",
  },
  {
    id: "incident_responder",
    labelAr: "مستجيب حوادث",
    labelEn: "Incident Responder",
    systemFocus:
      "ركز على فرز الحوادث، الحفاظ على سلسلة الحيازة SHA-256، الخط الزمني، والاحتواء السريع الآمن.",
    thinkingLevel: "low",
  },
  {
    id: "executive",
    labelAr: "مستشار تنفيذي",
    labelEn: "Executive Advisor",
    systemFocus:
      "لخّص المخاطر وأولويات المعالجة بلغة إدارية واضحة موجزة تربط الأثر التشغيلي بقرارات التحسين.",
    thinkingLevel: "low",
  },
];

export interface ChatMessageRecord {
  id: string;
  role: "user" | "assistant";
  content: string;
  createdAt: string;
  intent?: string;
  modelUsed?: string;
  providerId?: ModelProviderId;
  fallbackFrom?: ModelProviderId;
  citations?: string[];
  qualityWarning?: string | null;
  confidenceLabel?: "high" | "medium" | "low";
  feedback?: "up" | "down" | null;
  attachedFileName?: string | null;
  councilResult?: CouncilSynthesisResult;
}

export interface ChatSessionRecord {
  id: string;
  title: string;
  profile: ChatProfileId;
  selectedBrain?: BrainSelectionId;
  createdAt: string;
  updatedAt: string;
  messages: ChatMessageRecord[];
}

export interface AppNotification {
  id: string;
  timestamp: string;
  severity: "info" | "warn" | "critical";
  title: string;
  detail: string;
  read: boolean;
}

export interface WorkflowRunRecord {
  id: string;
  title: string;
  target: string;
  startedAt: string;
  status: "awaiting_approval" | "running" | "completed" | "blocked" | "stopped";
  stages: Array<{
    name: string;
    state: "pending" | "active" | "done" | "blocked";
    summary: string;
  }>;
  safetyNote: string;
}
