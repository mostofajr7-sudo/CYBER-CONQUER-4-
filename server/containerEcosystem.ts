export interface ContainerServiceSpec {
  id: string;
  name: string;
  group:
    | "Network Intelligence"
    | "Web Security Analysis"
    | "API Security Analysis"
    | "Code Review"
    | "Vulnerability Intelligence"
    | "Threat Intelligence"
    | "Malware Behavior Analysis"
    | "Digital Forensics"
    | "Log Analysis"
    | "Reporting";
  version: string;
  runtimeMode: "in_app_active" | "compose_ready" | "planned";
  descriptionAr: string;
  dependencies: string[];
  networkZone: "internal_isolated" | "egress_restricted" | "local_only";
  leastPrivilege: {
    nonRootUser: string;
    readOnlyRootFs: boolean;
    noNewPrivileges: boolean;
    memoryLimit: string;
    cpuLimit: string;
  };
  requiresApproval: boolean;
  healthEndpoint: string;
}

export const CONTAINER_REGISTRY: ContainerServiceSpec[] = [
  {
    id: "svc-network",
    name: "conquer-network-intel",
    group: "Network Intelligence",
    version: "1.2.0",
    runtimeMode: "in_app_active",
    descriptionAr: "تحليل مخرجات Nmap وكشف الانحراف وفحص النطاق YAML (يعمل داخلياً + قابل للعزل بحاوية على Kali).",
    dependencies: ["scope-checker", "evidence-store"],
    networkZone: "local_only",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "1.0" },
    requiresApproval: true,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-web",
    name: "conquer-web-security",
    group: "Web Security Analysis",
    version: "1.2.0",
    runtimeMode: "in_app_active",
    descriptionAr: "محلل HTTP/OWASP، الفحص الخارجي السلبي المحمي ضد SSRF، ومحوّل SQLmap/FFUF السلبي.",
    dependencies: ["scope-checker", "ssrf-guard"],
    networkZone: "egress_restricted",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "768m", cpuLimit: "1.0" },
    requiresApproval: true,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-api",
    name: "conquer-api-security",
    group: "API Security Analysis",
    version: "0.9.0",
    runtimeMode: "compose_ready",
    descriptionAr: "تحليل عقود OpenAPI/REST ومخاطر المصادقة وOWASP API Top 10 (مجهز للحاوية المحلية على Kali).",
    dependencies: ["svc-web", "scope-checker"],
    networkZone: "internal_isolated",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "0.5" },
    requiresApproval: true,
    healthEndpoint: "docker://conquer-api-security:8082/health",
  },
  {
    id: "svc-code",
    name: "conquer-code-review",
    group: "Code Review",
    version: "1.3.0",
    runtimeMode: "in_app_active",
    descriptionAr: "مراجعة الشيفرة المصدرية لـ 13 لغة وكشف الأسرار المكشوفة والأنماط الخطيرة.",
    dependencies: ["secret-redactor", "knowledge-rag"],
    networkZone: "internal_isolated",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "1024m", cpuLimit: "1.5" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-vuln",
    name: "conquer-vuln-intel",
    group: "Vulnerability Intelligence",
    version: "2.0.0",
    runtimeMode: "in_app_active",
    descriptionAr: "مزامنة CISA KEV + OSV + NVD/GHSA مع كاش دائم على القرص وحقن تلقائي في RAG.",
    dependencies: ["local-store", "knowledge-rag"],
    networkZone: "egress_restricted",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: false, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "0.5" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/vulns/sources",
  },
  {
    id: "svc-threat",
    name: "conquer-threat-intel",
    group: "Threat Intelligence",
    version: "1.1.0",
    runtimeMode: "in_app_active",
    descriptionAr: "تحليل مؤشرات الاختراق IOC وربطها بمصفوفة MITRE ATT&CK دون ادّعاء سببية تلقائية.",
    dependencies: ["svc-vuln", "knowledge-rag"],
    networkZone: "internal_isolated",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "0.5" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-malware",
    name: "conquer-malware-static",
    group: "Malware Behavior Analysis",
    version: "0.9.0",
    runtimeMode: "compose_ready",
    descriptionAr: "تحليل سلوكي وساكن معزول للعينات (موصى بتشغيله فقط داخل حاوية معزولة بدون شبكة على Kali).",
    dependencies: ["evidence-store"],
    networkZone: "internal_isolated",
    leastPrivilege: { nonRootUser: "10002:10002", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "1024m", cpuLimit: "1.0" },
    requiresApproval: true,
    healthEndpoint: "docker://conquer-malware-static:8086/health",
  },
  {
    id: "svc-forensics",
    name: "conquer-digital-forensics",
    group: "Digital Forensics",
    version: "1.1.0",
    runtimeMode: "in_app_active",
    descriptionAr: "توثيق سلسلة الحيازة وحساب بصمات SHA-256 والتحقق من سلامة الأدلة الرقمية.",
    dependencies: ["evidence-store", "audit-trail"],
    networkZone: "local_only",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "0.5" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-logs",
    name: "conquer-log-analysis",
    group: "Log Analysis",
    version: "1.1.0",
    runtimeMode: "in_app_active",
    descriptionAr: "تطبيع السجلات الأمنية واستخراج القرارات المحظورة وربطها بالخط الزمني.",
    dependencies: ["audit-trail"],
    networkZone: "internal_isolated",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "1.0" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/health",
  },
  {
    id: "svc-reporting",
    name: "conquer-reporting-engine",
    group: "Reporting",
    version: "2.0.0",
    runtimeMode: "in_app_active",
    descriptionAr: "توليد CONQUER MASTER REPORT ثنائي اللغة (HTML معقم، JSON، PDF Print) مع تتبّع الأدلة.",
    dependencies: ["evidence-store", "svc-vuln", "audit-trail"],
    networkZone: "local_only",
    leastPrivilege: { nonRootUser: "10001:10001", readOnlyRootFs: true, noNewPrivileges: true, memoryLimit: "512m", cpuLimit: "0.5" },
    requiresApproval: false,
    healthEndpoint: "/api/conquer/health",
  },
];

export interface UnifiedEngineSpec {
  num: number;
  id: string;
  name: string;
  nameAr: string;
  status: "IMPLEMENTED" | "PARTIAL" | "PLANNED";
  location: string;
  note: string;
}

export const UNIFIED_14_ENGINES: UnifiedEngineSpec[] = [
  { num: 1, id: "net", name: "Network Intelligence Engine", nameAr: "ذكاء الشبكة والمنافذ", status: "IMPLEMENTED", location: "الشبكة والنطاق", note: "Nmap Parser + YAML Scope + Drift." },
  { num: 2, id: "web", name: "Web Security Analysis Engine", nameAr: "تحليل أمن الويب", status: "IMPLEMENTED", location: "الكود والثغرات / المهمة التلقائية", note: "HTTP Evidence + فحص رؤوس سلبي SSRF-Safe + FFUF/SQLmap." },
  { num: 3, id: "api", name: "API Security Engine", nameAr: "تحليل أمن الواجهات API", status: "PARTIAL", location: "مركز الحاويات", note: "موثّق كخدمة معزولة ومرتبط بمحلل HTTP؛ يتطلب محلل OpenAPI مخصص لاحقاً." },
  { num: 4, id: "code", name: "Code Review Engine", nameAr: "مراجعة الكود (13 لغة)", status: "IMPLEMENTED", location: "الكود والثغرات", note: "فحص الأنماط الأمنية والأسرار المكشوفة." },
  { num: 5, id: "vuln", name: "Vulnerability Intelligence Engine", nameAr: "استخبارات الثغرات", status: "IMPLEMENTED", location: "الكود والثغرات", note: "مزامنة متعددة المصادر (CISA KEV + OSV + NVD/GHSA) مربوطة بـ RAG." },
  { num: 6, id: "threat", name: "Threat Intelligence Engine", nameAr: "استخبارات التهديدات", status: "IMPLEMENTED", location: "الكود والثغرات", note: "IOC Extraction وربط MITRE ATT&CK." },
  { num: 7, id: "malware", name: "Malware Behavior Analysis Engine", nameAr: "تحليل سلوك البرمجيات الخبيثة", status: "PARTIAL", location: "مختبر التهديدات / الحاويات", note: "تحليل ساكن ونصي؛ التحليل الديناميكي يحتاج حاوية Sandbox معزولة على Kali." },
  { num: 8, id: "logs", name: "Log Analysis Engine", nameAr: "تحليل السجلات", status: "IMPLEMENTED", location: "الجنائيات / المهمة التلقائية", note: "تطبيع السجلات واستخراج قرارات الحظر." },
  { num: 9, id: "forensics", name: "Digital Forensics Engine", nameAr: "الجنائيات الرقمية", status: "IMPLEMENTED", location: "الجنائيات والحيازة", note: "بصمات SHA-256 وسلسلة الحيازة." },
  { num: 10, id: "iam", name: "IAM Security Analysis", nameAr: "تحليل الهوية والصلاحيات", status: "PLANNED", location: "MOSTAFA CONTROL (مخطط)", note: "يتطلب موصلات AD/IAM/Cloud مخصصة." },
  { num: 11, id: "cloud", name: "Cloud Security Analysis", nameAr: "تحليل أمن السحابة وIaC", status: "PLANNED", location: "مركز الحاويات (مخطط)", note: "مخطط لدمج Checkov/Trivy في حاوية معزولة." },
  { num: 12, id: "config", name: "Configuration Review Engine", nameAr: "مراجعة الإعدادات", status: "PARTIAL", location: "الشبكة / المهمة التلقائية", note: "مراجعة Baseline وDrift وترويسات HTTP الحالية." },
  { num: 13, id: "risk", name: "Risk Assessment Engine", nameAr: "تقييم وترتيب المخاطر", status: "IMPLEMENTED", location: "التحقق / المهمة التلقائية", note: "فرز الخطورة والتأكد البشري ومنع الإيجابيات الكاذبة." },
  { num: 14, id: "remediation", name: "Remediation Engine", nameAr: "محرك المعالجة وإعادة الاختبار", status: "IMPLEMENTED", location: "التحقق / Master Report", note: "خطط إصلاح وتتبع حالة Retest لكل نتيجة." },
];

export function generateLeastPrivilegeComposeYaml(): string {
  return `# CYBER CONQUER 4 — MOSTAFA CONTROL
# Least-Privilege Container Ecosystem for Kali Linux
# NOTE: Containers alone are not a full security boundary; keep independent Scope Checker & Human Approvals enabled.
services:
  conquer-control:
    image: node:22-alpine
    container_name: conquer-mostafa-control
    user: "10001:10001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    ports:
      - "127.0.0.1:3000:3000"
    volumes:
      - ./:/app:ro
      - conquer-data:/app/.conquer-data
    working_dir: /app
    command: ["node", "server.ts"]
    networks:
      - conquer_internal
    mem_limit: 1024m
    cpus: 1.5
    restart: unless-stopped

  conquer-malware-static:
    image: alpine:3.20
    container_name: conquer-malware-static
    user: "10002:10002"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    networks:
      - conquer_isolated_no_egress
    mem_limit: 1024m
    cpus: 1.0
    command: ["sh", "-c", "sleep infinity"]
    profiles: ["kali-lab"]

  conquer-vuln-intel:
    image: node:22-alpine
    container_name: conquer-vuln-intel
    user: "10001:10001"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    networks:
      - conquer_internal
    mem_limit: 512m
    cpus: 0.5
    command: ["sh", "-c", "echo 'Synced by MOSTAFA CONTROL /api/conquer/vulns/sync' && sleep infinity"]
    profiles: ["kali-lab"]

networks:
  conquer_internal:
    driver: bridge
  conquer_isolated_no_egress:
    driver: bridge
    internal: true

volumes:
  conquer-data:
`;
}
