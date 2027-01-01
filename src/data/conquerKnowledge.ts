import type {
  ComponentStatusItem,
  KnowledgeBaseEntry,
  PluginManifestItem,
} from "../types/conquer";

export const DEFAULT_SCOPE_YAML = `engagement: "CYBER CONQUER 4 — Authorized Lab Assessment"
authorized_by: "MOSTOFAJR7"
valid_from: "2026-01-01"
valid_until: "2027-12-31"
working_hours: "00:00-23:59"
block_shell_chaining: true

allowed_targets:
  - "192.168.10.0/24"
  - "192.168.10.10"
  - "192.168.10.20"
  - "192.168.10.1"
  - "*.lab.internal"
  - "lab.internal"

denied_targets:
  - "billing.lab.internal"
  - "prod.external.com"
  - "rm -rf"
  - "mkfs"

allowed_command_prefixes:
  - "nmap -sV -T3"
  - "curl -I"
  - "curl -sS"
  - "dig"
  - "openssl s_client"
  - "ss -tulpn"`;

export const SAMPLE_NMAP_LAB = `Nmap scan report for WEB-01.lab.internal (192.168.10.10)
Host is up (0.0012s latency).
PORT    STATE SERVICE  VERSION
22/tcp  open  ssh      OpenSSH 8.9p1 Ubuntu
80/tcp  open  http     nginx 1.18.0
443/tcp open  ssl/http nginx 1.18.0
OS details: Linux 5.15

Nmap scan report for DB-01.lab.internal (192.168.10.20)
Host is up (0.0018s latency).
PORT     STATE SERVICE    VERSION
22/tcp   open  ssh        OpenSSH 8.9p1
5432/tcp open  postgresql PostgreSQL DB 14.9
OS details: Linux 5.15

Nmap scan report for GW-01.lab.internal (192.168.10.1)
Host is up (0.0005s latency).
PORT   STATE SERVICE VERSION
53/tcp open  domain  dnsmasq 2.86
80/tcp open  http    RouterOS httpd`;

export const SAMPLE_SECURITY_LOGS = `2026-12-29T08:14:02Z sshd[1021]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2
2026-12-29T08:14:05Z sshd[1021]: Failed password for invalid user root from 203.0.113.45 port 51235 ssh2
2026-12-29T08:14:08Z sshd[1021]: Failed password for invalid user deploy from 203.0.113.45 port 51239 ssh2
2026-12-29T08:15:11Z nginx[412]: 192.168.10.10 - "GET /api/v1/users?id=1 HTTP/1.1" 403 unauthorized
2026-12-29T08:16:40Z ufw[88]: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=192.168.10.20 PROTO=TCP DPT=5432
2026-12-29T08:18:02Z sudo[1420]: operator : TTY=pts/0 ; PWD=/home/MOSTOFAJR7/conquer ; COMMAND=/usr/bin/systemctl status ollama`;

export const SAMPLE_CODE_PYTHON = `import sqlite3
import os

def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # مثال مختبري لمراجعة التعامل مع المدخلات
    query = f"SELECT id, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()

def load_debug_config():
    api_key = "sk-examplePlaceholderDoNotUse123456"
    debug = True
    return {"debug": debug, "key_len": len(api_key)}`;

export const COMPONENT_STATUS_MATRIX: ComponentStatusItem[] = [
  {
    id: "cmp-scope",
    name: "Scope Checker (YAML)",
    layer: "الحوكمة والأمان",
    version: "v4.0-web",
    status: "IMPLEMENTED",
    scopeNote: "يعمل محلياً وبشكل مستقل تماماً عن النموذج اللغوي.",
    modules: "YAML Parser · Date/Hours · Deny-Wins · Command Prefix",
    knownIssues: "لا يدعم قواعد CIDR IPv6 في هذه النسخة.",
    nextStep: "مزامنة ملف YAML مع نسخة Python في مسار conquer/scope/.",
  },
  {
    id: "cmp-nmap",
    name: "Network Intelligence (Nmap Parser)",
    layer: "محركات التحليل",
    version: "v4.0-web",
    status: "INTEGRATED",
    scopeNote: "يحلل مخرجات XML والنص العادي ويربطها مباشرة بـ Asset Graph.",
    modules: "XML Parser · Text Parser · Risk Classifier · AI Insight",
    knownIssues: "تقييم OS يعتمد على ما يورده مخرج Nmap فقط.",
    nextStep: "إضافة مقارنة خط الأساس (Baseline Comparison).",
  },
  {
    id: "cmp-code",
    name: "Code Intelligence (13 Languages)",
    layer: "محركات التحليل",
    version: "v4.0-web",
    status: "IMPLEMENTED",
    scopeNote: "مراجعة أمنية مرتبطة بأرقام الأسطر مع إخفاء الأسرار قبل الإرسال.",
    modules: "Line Viewer · Secret Redactor · CWE/MITRE Mapping",
    knownIssues: "يعمل داخل المعاينة عبر خادم Gemini؛ يحتاج ربط محلي مع Ollama.",
    nextStep: "إضافة تحليل الفروقات (Diff/Regression) وSBOM.",
  },
  {
    id: "cmp-artex",
    name: "ARTEX Dual-Graph & Approvals",
    layer: "القلب التشغيلي",
    version: "v4.0-web",
    status: "INTEGRATED",
    scopeNote: "دمج خريطة الأصول والاستكشاف وبوابات الموافقة وحزمة Docker.",
    modules: "Dual-Graph SVG · Approval Gates · LiteLLM Routing",
    knownIssues: "تكامل الخادم الفعلي مع BaaRai/ARTEX يتم عبر حزمة Docker على Kali.",
    nextStep: "تطوير ARTEX Connector داخلي موحد بواجهات REST.",
  },
  {
    id: "cmp-orchestrator",
    name: "Intelligence Orchestrator",
    layer: "طبقة التنسيق",
    version: "v1.0-web",
    status: "IMPLEMENTED",
    scopeNote: "يصنّف الطلب ويحدد المحرك المطلوب بعد المرور عبر Scope Checker.",
    modules: "Intent Classifier · Guard Check · Trace View",
    knownIssues: "لا ينفّذ أدوات خارجية تلقائياً (تصميم مقيّد الصلاحيات).",
    nextStep: "ربطه بدورة حياة Workflow متعددة الخطوات.",
  },
  {
    id: "cmp-correlation",
    name: "Evidence Correlation Engine",
    layer: "طبقة الأدلة",
    version: "v1.0-web",
    status: "IMPLEMENTED",
    scopeNote: "يربط النتائج حول كل أصل بين الشبكة وHTTP والكود والتهديدات.",
    modules: "Asset Grouping · Source Tracking · Contradiction Alert",
    knownIssues: "الارتباط يعتمد على تطابق الأصل والأسماء الدلالية الحالية.",
    nextStep: "بناء Vulnerability Intelligence Graph الكامل.",
  },
  {
    id: "cmp-forensics",
    name: "Log Intelligence & Chain of Custody",
    layer: "الجنائيات الرقمية",
    version: "v1.0-web",
    status: "IMPLEMENTED",
    scopeNote: "بصمة SHA-256 حقيقية داخل المتصفح عبر Web Crypto API.",
    modules: "Log Normalizer · Timeline Builder · SHA-256 Custody",
    knownIssues: "تخزين الملفات الثنائية الكبيرة غير مفعّل في localStorage.",
    nextStep: "دعم تحليل Windows EVTX من خلال الخلفية المحلية.",
  },
  {
    id: "cmp-v4-local",
    name: "CONQUER4 V4 Deep (Ollama GGUF)",
    layer: "البنية المحلية",
    version: "V4 Deep",
    status: "VERIFIED",
    scopeNote: "بصمة SHA256 للملف على Google Drive موثقة؛ التنزيل على Windows قيد التأكيد.",
    modules: "conquer-v4-deep.Q4_K_M.gguf (0.918 GB) · Modelfile",
    knownIssues: "دقة ربط MITRE وبعض صياغات AR/EN تحتاج تحسيناً في الجولات القادمة.",
    nextStep: "تأكيد التنزيل على Windows وتشغيل Golden Set Benchmark.",
  },
  {
    id: "cmp-cloud",
    name: "Cloud & Kubernetes Security",
    layer: "محركات مستقبلية",
    version: "Roadmap",
    status: "PLANNED",
    scopeNote: "مراجعة IaC وDocker وKubernetes غير مفعّلة بعد كمحرك مستقل.",
    modules: "Kubernetes · Terraform · Drift Analysis",
    knownIssues: "غير مبني بعد.",
    nextStep: "البدء في المرحلة الرابعة من خارطة الطريق.",
  },
  {
    id: "cmp-enterprise",
    name: "Enterprise RBAC & Air-Gapped Updater",
    layer: "إدارة مؤسسية",
    version: "Roadmap",
    status: "PROPOSED",
    scopeNote: "متعدد المستخدمين والصلاحيات وتحديثات Offline المؤسسية.",
    modules: "RBAC · Multi-Project · Backup Policy",
    knownIssues: "خارج نطاق النسخة الفردية الحالية.",
    nextStep: "دراسة الجدوى بعد استقرار النسخة المحلية الأساسية.",
  },
];

export const LOCAL_KNOWLEDGE_BASE: KnowledgeBaseEntry[] = [
  {
    id: "kb-mitre-1190",
    category: "MITRE",
    code: "T1190",
    titleAr: "استغلال تطبيق مواجه للعامة",
    titleEn: "Exploit Public-Facing Application",
    summary:
      "يشير إلى استغلال خلل في برنامج أو إعدادات خدمة ويب مكشوفة للشبكة. لا يُعتبر وجود المنفذ وحده دليلاً على وجود ثغرة.",
    mitigation:
      "تحديث البرمجيات، تطبيق WAF، التحقق من المدخلات، وتقليص سطح الهجوم.",
    source: "MITRE ATT&CK Enterprise",
    version: "v15",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-mitre-1110",
    category: "MITRE",
    code: "T1110",
    titleAr: "محاولات تخمين بيانات الدخول",
    titleEn: "Brute Force",
    summary:
      "تكرار محاولات المصادقة الفاشلة (مثل سجلات sshd Failed password) لاكتشاف كلمات المرور.",
    mitigation:
      "تفعيل المصادقة بالمفاتيح، MFA، Fail2ban، وتقييد معدل الطلبات (Rate Limiting).",
    source: "MITRE ATT&CK Enterprise",
    version: "v15",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-cwe-89",
    category: "CWE",
    code: "CWE-89",
    titleAr: "بناء غير سليم لاستعلامات SQL",
    titleEn: "SQL Injection",
    summary:
      "دمج مدخلات المستخدم مباشرة في نصوص استعلام قاعدة البيانات بدون معاملات مهيأة.",
    mitigation:
      "استخدام Prepared Statements / Parameterized Queries وصلاحيات قاعدة بيانات دنيا.",
    source: "MITRE CWE",
    version: "4.14",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-cwe-798",
    category: "CWE",
    code: "CWE-798",
    titleAr: "تضمين بيانات اعتماد ثابتة في الكود",
    titleEn: "Use of Hard-coded Credentials",
    summary:
      "كتابة مفاتيح API أو كلمات مرور داخل الكود المصدري مما يعرضها للتسريب عبر Git أو البناء.",
    mitigation:
      "نقل الأسرار إلى متغيرات البيئة أو خزنة أسرار وتدوير أي مفتاح تم كشفه فوراً.",
    source: "MITRE CWE",
    version: "4.14",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-owasp-a05",
    category: "OWASP",
    code: "A05:2021",
    titleAr: "سوء إعدادات الأمان",
    titleEn: "Security Misconfiguration",
    summary:
      "يشمل غياب رؤوس الحماية (CSP/HSTS)، تفعيل وضع التطوير في الإنتاج، أو كشف إصدارات الخوادم.",
    mitigation:
      "تطبيق قوائم التقوية (Hardening)، تعطيل الشعارات الكاشفة للإصدار، ومراجعة الإعدادات دورياً.",
    source: "OWASP Top 10",
    version: "2021",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-owasp-a01",
    category: "OWASP",
    code: "A01:2021",
    titleAr: "خلل في التحكم بالوصول",
    titleEn: "Broken Access Control",
    summary:
      "السماح لمستخدم غير مصرح له بالوصول إلى موارد أو إجراءات خارج صلاحياته المحددة.",
    mitigation:
      "تطبيق مبدأ أقل صلاحية (Least Privilege)، والرفض الافتراضي (Deny by Default) على الخادم.",
    source: "OWASP Top 10",
    version: "2021",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-cvss-guide",
    category: "CVSS",
    code: "CVSS v3.1",
    titleAr: "إرشادات تصنيف شدة المخاطر",
    titleEn: "CVSS Severity Bands",
    summary:
      "منخفض: 0.1–3.9 | متوسط: 4.0–6.9 | مرتفع: 7.0–8.9 | حرج: 9.0–10.0. يجب التمييز دائماً بين التقييم الأولي والنتيجة المؤكدة بدليل.",
    mitigation:
      "توثيق سياق الأصل والأثر التشغيلي الفعلي بجانب الدرجة الرقمية.",
    source: "FIRST CVSS",
    version: "3.1",
    updatedAt: "2026-12-01",
  },
  {
    id: "kb-nist-audit",
    category: "NIST",
    code: "SP 800-53 AU",
    titleAr: "التدقيق والمساءلة وسلسلة الحيازة",
    titleEn: "Audit & Chain of Custody",
    summary:
      "حفظ سجل زمني غير قابل للتلاعب للقرارات الأمنية ومصادر الأدلة وبصمات SHA-256.",
    mitigation:
      "تسجيل جميع قرارات Scope Checker، والتحقق من البصمة عند استلام أو مراجعة كل دليل.",
    source: "NIST",
    version: "Rev.5",
    updatedAt: "2026-12-01",
  },
];

export const PLUGIN_MANIFESTS: PluginManifestItem[] = [
  {
    id: "plg-scope",
    name: "scope-checker-yaml",
    version: "1.4.0",
    description:
      "بوابة التحقق المستقلة من ملفات نطاق YAML والتواريخ وساعات العمل وبادئات الأوامر.",
    permissions: ["fs:read(configs/scope.yaml)", "audit:write"],
    inputSchema: "{ targetOrCommand: string, timestamp: ISO8601 }",
    outputSchema: "{ allowed: boolean, reason: string, checks: Check[] }",
    resourceLimit: "CPU < 50ms · RAM < 16MB · No Network",
    auditEnabled: true,
    healthStatus: "active",
  },
  {
    id: "plg-nmap",
    name: "nmap-xml-text-parser",
    version: "1.2.1",
    description:
      "تحويل مخرجات Nmap بصيغة XML أو نص عادي إلى بنية مضيفين ومنافذ ومخاطر منظمة.",
    permissions: ["fs:read(inbox/*.xml)", "assets:propose"],
    inputSchema: "{ rawNmap: string }",
    outputSchema: "NmapHostRecord[]",
    resourceLimit: "CPU < 200ms · RAM < 32MB · No Network",
    auditEnabled: true,
    healthStatus: "active",
  },
  {
    id: "plg-code",
    name: "code-intelligence-13",
    version: "1.0.0",
    description:
      "مراجع أكواد دفاعي لـ 13 لغة برمجة مع إخفاء الأسرار وربط الملاحظات بأرقام الأسطر.",
    permissions: ["secrets:redact", "llm:route(code)"],
    inputSchema: "{ language: CodeLanguage, code: string }",
    outputSchema: "{ summary: string, findings: CodeFinding[] }",
    resourceLimit: "Max 40KB source · Sandboxed Prompt",
    auditEnabled: true,
    healthStatus: "active",
  },
  {
    id: "plg-forensics",
    name: "forensics-custody-sha256",
    version: "1.0.0",
    description:
      "توحيد السجلات وبناء الخط الزمني وتسجيل سلسلة الحيازة ببصمة SHA-256.",
    permissions: ["crypto:sha256", "audit:write"],
    inputSchema: "{ evidenceName: string, rawContent: string }",
    outputSchema: "CustodyItem",
    resourceLimit: "Local Web Crypto · Zero Upload",
    auditEnabled: true,
    healthStatus: "active",
  },
  {
    id: "plg-artex",
    name: "artex-connector-bridge",
    version: "0.9.0",
    description:
      "طبقة ربط مع BaaRai/ARTEX لتبادل الأصول والأدلة المنظمة دون نقل صلاحيات هجومية.",
    permissions: ["http:localhost(artex)", "scope:enforce"],
    inputSchema: "{ assetGraph: object, findings: object[] }",
    outputSchema: "{ synced: boolean, rejectedOutOfScope: number }",
    resourceLimit: "127.0.0.1 only · Deny by default",
    auditEnabled: true,
    healthStatus: "ready",
  },
  {
    id: "plg-ollama",
    name: "ollama-local-bridge",
    version: "1.1.0",
    description:
      "جسر تشغيل محلي مع Ollama لنموذج conquer4-v4 في البيئات المعزولة Air-Gapped.",
    permissions: ["http:127.0.0.1:11434"],
    inputSchema: "{ model: 'conquer4-v4', prompt: string }",
    outputSchema: "{ response: string, latencyMs: number }",
    resourceLimit: "Offline Runtime · Zero External API",
    auditEnabled: true,
    healthStatus: "ready",
  },
];

export const CONQUER_PROJECT_TREE = `conquer/
├── core/
│   ├── orchestrator/
│   ├── context/
│   ├── reasoning/
│   └── router/
├── artex/
│   ├── core/
│   ├── intelligence/
│   ├── insight/
│   └── connectors/
├── scope/
├── policies/
├── permissions/
├── engines/
│   ├── network/
│   ├── vulnerability/
│   ├── code/
│   ├── web/
│   ├── threat/
│   ├── malware/
│   ├── forensics/
│   ├── logs/
│   ├── identity/
│   └── cloud/
├── evidence/
├── knowledge/
├── parsers/
├── plugins/
├── llm/
├── reports/
├── audit/
├── workflows/
├── enterprise/
├── configs/
├── data/
├── models/
├── training/
├── evaluation/
├── tests/
├── docs/
├── engagements/
└── inbox/`;
