import { readLocalJson, writeLocalJson } from "./platformStore.ts";

export interface KnowledgeDocument {
  id: string;
  title: string;
  category:
    | "identity"
    | "architecture"
    | "module"
    | "api"
    | "workflow"
    | "governance"
    | "decision"
    | "issue"
    | "vuln_intel"
    | "test_status";
  source: string;
  updatedAt: string;
  version: string;
  status: "IMPLEMENTED" | "PARTIAL" | "PLANNED" | "VERIFIED";
  content: string;
  tags: string[];
}

export interface KnowledgeIndexState {
  version: string;
  lastReindexedAt: string;
  totalDocs: number;
  docs: KnowledgeDocument[];
}

export interface RagSearchHit {
  doc: KnowledgeDocument;
  score: number;
  matchedTerms: string[];
  snippet: string;
}

const INDEX_FILE = "platform-knowledge-index.json";

export function buildBasePlatformDocs(): KnowledgeDocument[] {
  const now = new Date().toISOString();
  const ver = "4.2.0-mostafa-control";

  return [
    {
      id: "kb-identity",
      title: "هوية المنصة — CYBER CONQUER 4 — MOSTAFA CONTROL",
      category: "identity",
      source: "Platform Directive & Core Identity",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["identity", "mostofajr7", "mostafa control", "cyber conquer 4", "kali"],
      content:
        "CYBER CONQUER 4 — MOSTAFA CONTROL هي منصة استخبارات أمنية دفاعية محلية موحدة تعمل من المتصفح (Browser-Based Local Platform) على Kali Linux، من تأسيس وتطوير MOSTOFAJR7 (Mostafa Mohamed). المنصة ليست مجرد Chatbot، بل منظومة تنسيق تشمل MOSTAFA CONTROL، ومحركات أمنية مترابطة، ونظام معرفة دائم وRAG، وإدارة أدلة وتقارير موحدة.",
    },
    {
      id: "kb-architecture",
      title: "المعمارية العامة وتدفق البيانات (Data Flow)",
      category: "architecture",
      source: "System Architecture Spec",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["architecture", "data flow", "backend", "api", "browser"],
      content:
        "تدفق المنصة: Browser Interface ← Local Backend API (Express /api/conquer/*) ← MOSTAFA CONTROL (AI Orchestrator, Task Dispatcher, Policy Enforcement, Tool & Container Registry, Session/Evidence/Report Managers) ← ARTEX Orchestration & Independent Scope Checker ← 14 Cybersecurity Engines / Container Ecosystem ← Evidence Normalization & SHA-256 Correlation ← Final Unified Reporting (AR/EN, HTML, JSON, PDF Print).",
    },
    {
      id: "kb-mostafa-control",
      title: "مركز التحكم المركزي — MOSTAFA CONTROL",
      category: "module",
      source: "src/components/MostafaControlView.tsx",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["mostafa control", "orchestrator", "task dispatcher", "session", "policy", "health"],
      content:
        "طبقة التحكم المركزية MOSTAFA CONTROL تنسق 11 مكوّناً: AI Orchestrator، ARTEX Integration، Task Dispatcher، Tool Registry، Container Manager، Session Manager، Workflow Manager، Policy Enforcement، Evidence Manager، Report Manager، وSystem Health Monitor. لا تمتلك هذه الطبقة صلاحيات Root غير محدودة، وتخضع دائماً لفاحص النطاق المستقل وزر الإيقاف الطارئ E-Stop.",
    },
    {
      id: "kb-artex",
      title: "تكامل ARTEX وحدوده الفعلية",
      category: "module",
      source: "src/components/ArtexKitView.tsx + server/artexKit.ts",
      updatedAt: now,
      version: ver,
      status: "PARTIAL",
      tags: ["artex", "orchestration", "core", "guard", "insight", "connector", "docker"],
      content:
        "التصور المعماري لـ ARTEX يقسّمه إلى: ARTEX CORE (إدارة المهام والحالة)، ARTEX INTELLIGENCE (دعم السياق)، ARTEX GUARD (السياسات والقيود)، ARTEX INSIGHT (تجميع الأدلة)، وARTEX CONNECTOR (التكامل). فعلياً في هذه المعاينة: يتوفر DualGraph، بوابات الموافقة البشرية، وسكربت docker-compose.artex-gemini.yml مع LiteLLM. أما الاتصال بحاوية BaaRai/ARTEX خارجية حية فيحتاج تشغيل الحزمة على جهاز Kali Linux.",
    },
    {
      id: "kb-scope-governance",
      title: "الحوكمة المستقلة — Scope Checker & Fail-Closed",
      category: "governance",
      source: "src/utils/securityGuards.ts",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["scope", "yaml", "fail-closed", "governance", "emergency stop", "audit", "approval"],
      content:
        "طبقة الحوكمة مستقلة تماماً عن النموذج اللغوي وعن ARTEX: تفحص YAML Scope Checker كل هدف بوضع Fail-Closed قبل أي عملية، وتفرض الموافقة البشرية الصريحة (Human Approval Gates)، وزر الإيقاف الطارئ E-Stop، وسجل تدقيق Audit Trail، وحجب الأسرار (Secret Redaction)، وحماية SSRF في الفحص الخارجي السلبي.",
    },
    {
      id: "kb-pentest-adapters",
      title: "محوّلات الاختبار المضبوط السلبية (135–143)",
      category: "module",
      source: "src/adapters/* + src/components/PentestManagerView.tsx",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["metasploit", "hydra", "sqlmap", "ffuf", "pentest", "adapters", "passive"],
      content:
        "أربعة محوّلات مستقلة وقابلة للاستبدال (Metasploit, Hydra, SQLmap, FFUF) تعمل بتحليل سلبي فقط للتقارير المصرح بها دون تنفيذ استغلال نشط: Hydra يحجب كلمات المرور تلقائياً إلى [REDACTED_CRED]، وSQLmap يجرد الحمولات ويربط CWE-89، وFFUF يبرز المسارات الحساسة مثل .env و.git. تمر النتائج عبر Authorization & Scope Gate وبصمة SHA-256 ومدقق النتائج.",
    },
    {
      id: "kb-autonomous-workflow",
      title: "دورة العمل التلقائية — Autonomous Security Workflow",
      category: "workflow",
      source: "src/components/AutonomousWorkflowView.tsx + src/utils/autonomousRunner.ts",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["workflow", "autonomous", "cross-engine", "master report", "parallel", "engines"],
      content:
        "يُدخل المستخدم رابطاً أو دومين أو IP، فيتحقق Scope Gate المستقل ثم تعمل 6 محركات متوازية (Nmap, Web Security, Code Review, Threat Intel, Log Analysis, ARTEX). تُزال التكرارات، وتُبنى علاقات Cross-Engine Intelligence غير السببية، وتُقفل استنتاجات الذكاء كفرضيات غير مؤكدة حتى تحقق بشري بدليل، مع إظهار أي محرك فاشل أو متخطى بشفافية داخل CONQUER MASTER REPORT (10 أقسام، عربي/إنجليزي، HTML/JSON/PDF Print).",
    },
    {
      id: "kb-jr7-terminal",
      title: "طرفية JR7 TERMINAL / Kali Command Center",
      category: "module",
      source: "src/components/ConquerTerminalDrawer.tsx",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["terminal", "jr7 terminal", "kali", "command", "explain", "logs", "tool launcher"],
      content:
        "JR7 TERMINAL هي واجهة طرفية موحدة داخل المتصفح (اختصار Ctrl + `). تعرض حالة الأدوات من Tool Registry، وتشغّل واجهات المحولات بالأمر open، وتشرح الأوامر وتحلل المخرجات والأخطاء عبر /api/conquer/terminal/explain، وتفحص النطاق بالأمر check، وتمنع أي تنفيذ هجومي نشط أو غير مصرح به خارج النطاق.",
    },
    {
      id: "kb-containers",
      title: "بيئة الحاويات المنظمة — Container Center",
      category: "module",
      source: "server/containerEcosystem.ts + src/components/ContainerCenterView.tsx",
      updatedAt: now,
      version: ver,
      status: "PARTIAL",
      tags: ["container", "docker", "isolation", "least-privilege", "services", "registry"],
      content:
        "يُنظّم Container Center عشر مجموعات خدمات منطقية: Network, Web, API, Code, Vuln Intel, Threat Intel, Malware Behavior, Digital Forensics, Log Analysis, Reporting. يوفر Registry وإصدارات واعتماديات وملف docker-compose.conquer4.yml معزولاً بأقل صلاحيات (no-new-privileges, read_only, non-root, internal network). تنويه شفاف: لا يعمل Docker Daemon مباشرة داخل هذه المعاينة، بل يُصدَّر للعمل على جهاز Kali Linux.",
    },
    {
      id: "kb-vuln-updater",
      title: "نظام التحديث التلقائي للثغرات — Vulnerability Intelligence Auto-Updater",
      category: "vuln_intel",
      source: "server/vulnAggregator.ts + src/components/VulnerabilityIntelView.tsx",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["cve", "cwe", "cvss", "cisa kev", "nvd", "osv", "ghsa", "auto-updater", "watchlist"],
      content:
        "يمتد النظام القائم (/api/conquer/vulns/kev) ليجمع ويُوحد تغذيات CISA KEV الرسمية وOSV وGitHub Security Advisories/NVD (عند التوافر)، مع كاش محلي دائم على القرص (.conquer-data/vuln-intel-store.json)، واكتشاف التكرار والفروقات (added/updated)، وسجل تاريخ التحديثات، وربط مباشر بـ Platform Knowledge Base وRAG دون إعادة تدريب أوزان النموذج. قاعدة أساسية: وجود CVE لا يعني تأثر الأصل دون التحقق من الإصدار والسياق والأدلة.",
    },
    {
      id: "kb-apis",
      title: "عقود الـ API الفعلية في الخادم المحلي",
      category: "api",
      source: "server.ts",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["api", "endpoints", "health", "rag", "models", "control", "containers", "vulns"],
      content:
        "أهم المسارات الفعلية: GET /api/conquer/health | GET /api/conquer/control/overview | GET /api/conquer/knowledge/index | POST /api/conquer/knowledge/reindex | POST /api/conquer/knowledge/search | GET /api/conquer/vulns/kev | GET /api/conquer/vulns/sources | POST /api/conquer/vulns/sync | GET /api/conquer/containers | GET /api/conquer/containers/compose | POST /api/conquer/terminal/explain | POST /api/conquer/autonomous/passive-check | GET /api/conquer/models/health | POST /api/conquer/models/invoke | POST /api/conquer/models/council | POST /api/conquer/chat/stream.",
    },
    {
      id: "kb-ai-decision",
      title: "قرار معماري: الانتقال عن GGUF/QLoRA إلى Model-Agnostic RAG + Tool Calling",
      category: "decision",
      source: "Master Directive §1 & §14",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["gguf", "lora", "qlora", "rag", "model router", "decision", "ai"],
      content:
        "المسار الأساسي للمنصة لا يعتمد على GGUF أو LoRA أو QLoRA أو Model Merge لحفظ معرفة المشروع، بل يستخدم Model Router + Multi-Model Gateway + Platform Knowledge Base + RAG + Tool Calling + Bilingual Evaluation. بناءً على قرار المالك: أُبقيت مراجع GGUF/QLoRA القديمة كخيار ثانوي مؤرشف داخل تبويب البيئة المحلية فقط دون حذف أي ملف من القرص.",
    },
    {
      id: "kb-14-engines",
      title: "سجل المحركات الأمنية الـ 14 الموحد",
      category: "module",
      source: "Platform Engine Registry",
      updatedAt: now,
      version: ver,
      status: "PARTIAL",
      tags: ["engines", "14 engines", "iam", "cloud", "api security", "configuration", "remediation"],
      content:
        "المحركات المنفذة فعلياً: (1) Network Intelligence (Nmap)، (2) Web Security (HTTP Analyzer)، (4) Code Review (13 لغة)، (5) Vulnerability Intelligence (KEV/OSV/NVD)، (6) Threat Intelligence (IOC/MITRE)، (7) Malware Behavior (Static Lab)، (8) Log Analysis، (9) Digital Forensics (SHA-256)، (13) Risk Assessment، (14) Remediation Planner. أما المحركات التي ما زالت واجهة/خطة جزئية فهي: (3) API Security، (10) IAM Security، (11) Cloud Security، (12) Configuration Review.",
    },
    {
      id: "kb-known-issues",
      title: "المشكلات المعروفة والفجوات الحالية (Known Issues)",
      category: "issue",
      source: "Phase 1 Project Audit",
      updatedAt: now,
      version: ver,
      status: "IMPLEMENTED",
      tags: ["known issues", "gaps", "database", "rbac", "docker", "audit"],
      content:
        "الفجوات الموثقة بصراحة: (1) لا يتصل Docker Daemon مباشرة داخل بيئة المعاينة السحابية؛ (2) التخزين الخلفي يعتمد حالياً على ملفات JSON محلية (.conquer-data) + localStorage للمتصفح (الترقية إلى SQLite/PostgreSQL موثقة كخيار مستقبلي)؛ (3) نظام RBAC وتسجيل الدخول متعدد المستخدمين ما زال مخططاً للاستخدام المؤسسي؛ (4) توجد 3 واجهات تقارير قابلة للتوحيد تدريجياً حول CONQUER MASTER REPORT.",
    },
    {
      id: "kb-test-status",
      title: "حالة الاختبارات والتحقق (PHASE 6)",
      category: "test_status",
      source: "tests/conquer4.test.ts",
      updatedAt: now,
      version: ver,
      status: "VERIFIED",
      tags: ["tests", "validation", "scope test", "rag test", "sha256", "xss", "golden set"],
      content:
        "تغطي حزمة الاختبارات المؤتمتة (tests/conquer4.test.ts): بوابة Scope Checker المستقلة (Fail-Closed)، تتبّع الأدلة وبصمات SHA-256، حجب كلمات المرور في Hydra وتجريد الحمولات في SQLmap، قفل استنتاجات الذكاء الاصطناعي، إزالة التكرار وروابط Cross-Engine غير السببية، استرجاع RAG باللغتين العربية والإنجليزية، وتهريب HTML لمنع XSS في التقارير المصدرة.",
    },
  ];
}

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}_.-]+/gu, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 2);
}

export function loadKnowledgeIndex(): KnowledgeIndexState {
  const existing = readLocalJson<KnowledgeIndexState | null>(INDEX_FILE, null);
  if (existing && Array.isArray(existing.docs) && existing.docs.length > 0) {
    return existing;
  }
  const baseDocs = buildBasePlatformDocs();
  const state: KnowledgeIndexState = {
    version: "4.2.0-mostafa-control",
    lastReindexedAt: new Date().toISOString(),
    totalDocs: baseDocs.length,
    docs: baseDocs,
  };
  writeLocalJson(INDEX_FILE, state);
  return state;
}

export function reindexKnowledge(extraDocs: KnowledgeDocument[] = []): KnowledgeIndexState {
  const baseDocs = buildBasePlatformDocs();
  const existing = readLocalJson<KnowledgeIndexState | null>(INDEX_FILE, null);
  const previousDynamic = (existing?.docs ?? []).filter((d) =>
    d.id.startsWith("vuln-feed-") || d.id.startsWith("custom-")
  );
  const map = new Map<string, KnowledgeDocument>();
  for (const d of baseDocs) map.set(d.id, d);
  for (const d of previousDynamic) map.set(d.id, d);
  for (const d of extraDocs) map.set(d.id, d);

  const docs = Array.from(map.values());
  const state: KnowledgeIndexState = {
    version: "4.2.0-mostafa-control",
    lastReindexedAt: new Date().toISOString(),
    totalDocs: docs.length,
    docs,
  };
  writeLocalJson(INDEX_FILE, state);
  return state;
}

export function upsertKnowledgeDocs(incoming: KnowledgeDocument[]): KnowledgeIndexState {
  const current = loadKnowledgeIndex();
  const map = new Map<string, KnowledgeDocument>();
  for (const d of current.docs) map.set(d.id, d);
  for (const d of incoming) map.set(d.id, d);
  const docs = Array.from(map.values());
  const state: KnowledgeIndexState = {
    ...current,
    lastReindexedAt: new Date().toISOString(),
    totalDocs: docs.length,
    docs,
  };
  writeLocalJson(INDEX_FILE, state);
  return state;
}

/**
 * Deterministic BM25-inspired local RAG retriever.
 * Transparent, offline-capable, zero hallucinated citations.
 */
export function searchKnowledgeRag(query: string, topK = 5): RagSearchHit[] {
  const index = loadKnowledgeIndex();
  const qTokens = Array.from(new Set(tokenize(query)));
  if (qTokens.length === 0) return [];

  const hits: RagSearchHit[] = [];
  for (const doc of index.docs) {
    const titleLower = doc.title.toLowerCase();
    const tagsLower = doc.tags.join(" ").toLowerCase();
    const contentLower = doc.content.toLowerCase();

    let score = 0;
    const matchedTerms: string[] = [];

    for (const term of qTokens) {
      let matched = false;
      if (titleLower.includes(term)) {
        score += 4.5;
        matched = true;
      }
      if (tagsLower.includes(term)) {
        score += 3.2;
        matched = true;
      }
      if (contentLower.includes(term)) {
        const occurrences = Math.min(contentLower.split(term).length - 1, 4);
        score += 1.2 + occurrences * 0.4;
        matched = true;
      }
      if (matched) matchedTerms.push(term);
    }

    if (score > 0) {
      const normalizedScore = Math.min(100, Math.round((score / (qTokens.length * 4.2)) * 100));
      hits.push({
        doc,
        score: normalizedScore,
        matchedTerms,
        snippet: doc.content.slice(0, 260) + (doc.content.length > 260 ? "..." : ""),
      });
    }
  }

  return hits.sort((a, b) => b.score - a.score).slice(0, Math.max(1, Math.min(topK, 12)));
}
