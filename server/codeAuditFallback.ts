export interface DeterministicCodeFinding {
  line: number;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: "confirmed" | "potential";
  issue: string;
  impact: string;
  remediation: string;
  cweId: string;
  mitreId: string;
  suggestedPatch: string;
}

interface StaticRule {
  pattern: RegExp;
  severity: DeterministicCodeFinding["severity"];
  confidence: DeterministicCodeFinding["confidence"];
  issue: string;
  impact: string;
  remediation: string;
  cweId: string;
  mitreId: string;
  suggestedPatch: string;
}

const STATIC_SECURITY_RULES: StaticRule[] = [
  {
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(?:\+\s*[a-zA-Z_$]|\$\{[^}]+\}|f["'][^"']*\{)/i,
    severity: "critical",
    confidence: "confirmed",
    issue: "احتمال حقن SQL نتيجة دمج مدخلات مباشرة في الاستعلام",
    impact: "قد يؤدي إلى قراءة أو تعديل أو حذف بيانات غير مصرّح بها في قاعدة البيانات.",
    remediation: "استخدم الاستعلامات المُعامَلة (Parameterized Queries / Prepared Statements) بدلاً من دمج النصوص.",
    cweId: "CWE-89",
    mitreId: "T1190",
    suggestedPatch: 'db.query("SELECT id, name FROM users WHERE id = ?", [userId]);',
  },
  {
    pattern: /\b(?:exec|execSync|os\.system|subprocess\.(?:run|Popen|call))\b[^\n]*(?:shell\s*=\s*True|\$\{|\+\s*[a-zA-Z_]|f["'])/i,
    severity: "critical",
    confidence: "confirmed",
    issue: "خطر حقن أوامر النظام عبر تمرير مدخلات ديناميكية إلى Shell",
    impact: "قد يمكّن تنفيذ أوامر عشوائية على الخادم بصلاحيات العملية الجارية.",
    remediation: "استبدل استدعاء الصدفة بـ execFile / spawn مع مصفوفة وسائط صريحة وshell: false وقائمة سماح.",
    cweId: "CWE-78",
    mitreId: "T1059",
    suggestedPatch: 'spawnSync("nmap", ["--version"], { shell: false, encoding: "utf8" });',
  },
  {
    pattern: /\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()/i,
    severity: "high",
    confidence: "confirmed",
    issue: "حقن DOM مباشر قد يعرّض التطبيق لهجمات XSS",
    impact: "تنفيذ شيفرات JavaScript غير موثوقة داخل متصفح المستخدم وسرقة الجلسة.",
    remediation: "استخدم ربط النصوص الآمن لإطار العمل أو عقم المخرجات بمكتبة موثوقة مثل DOMPurify.",
    cweId: "CWE-79",
    mitreId: "T1189",
    suggestedPatch: "<span>{sanitizedText}</span>",
  },
  {
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))/i,
    severity: "high",
    confidence: "confirmed",
    issue: "تنفيذ شيفرة ديناميكية أو فك تسلسل غير آمن",
    impact: "قد يؤدي إلى تنفيذ شيفرة عن بُعد عند معالجة مدخلات خارجية.",
    remediation: "استخدم JSON.parse أو yaml.safe_load وامتنع عن eval مع البيانات غير الموثوقة.",
    cweId: "CWE-502",
    mitreId: "T1059",
    suggestedPatch: "const data = JSON.parse(rawInput); // أو yaml.safe_load(rawInput)",
  },
  {
    pattern: /(?:DEBUG\s*=\s*True|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/i,
    severity: "medium",
    confidence: "confirmed",
    issue: "تعطيل التحقق من شهادات TLS أو تفعيل وضع التطوير الحساس",
    impact: "يعرّض الاتصال لهجمات الوسيط (MITM) أو يكشف تفاصيل تتبع الأخطاء.",
    remediation: "أبقِ التحقق من شهادات TLS مفعّلاً واجعل DEBUG=False في بيئات التشغيل.",
    cweId: "CWE-295",
    mitreId: "T1557",
    suggestedPatch: "const agentOptions = { rejectUnauthorized: true }; // DEBUG=False",
  },
  {
    pattern: /(?:readFile(?:Sync)?|open\s*\(|path\.join\s*\([^\n]*req\.(?:query|params|body))/i,
    severity: "high",
    confidence: "potential",
    issue: "مسار ملف قد يقبل اجتياز المجلدات (Path Traversal)",
    impact: "قراءة ملفات حساسة خارج الدليل المحدد عند غياب التحقق من المسار النهائي.",
    remediation: "طبّع المسار عبر path.resolve وتحقق من بدئه بـ baseDir + path.sep.",
    cweId: "CWE-22",
    mitreId: "T1083",
    suggestedPatch:
      'const safePath = path.resolve(BASE_DIR, path.basename(userFile));\nif (!safePath.startsWith(BASE_DIR + path.sep)) throw new Error("Invalid path");',
  },
  {
    pattern: /(?:[REDACTED_SECRET]|(?:api[_-]?key|password|secret|token)\s*[:=]\s*["'][^"'\s]{4,}["'])/i,
    severity: "high",
    confidence: "potential",
    issue: "بيانات اعتماد أو سر برمجي ضمن الشيفرة المصدرية",
    impact: "تسريب المفاتيح أو كلمات المرور بمجرد مشاركة المستودع أو مراجعته.",
    remediation: "انقل الأسرار إلى متغيرات البيئة (process.env / Secrets) ولا تخزنها في الكود.",
    cweId: "CWE-798",
    mitreId: "T1552",
    suggestedPatch: "const apiKey = process.env.SERVICE_API_KEY;",
  },
  {
    pattern: /\bfetch\s*\([^\n]*(?:req\.|url|target|endpoint)/i,
    severity: "medium",
    confidence: "potential",
    issue: "طلب HTTP من الخادم بناءً على رابط مُمرر قد يحتاج حماية SSRF",
    impact: "إمكانية توجيه الخادم لفحص شبكات داخلية أو عناوين Metadata السحابية.",
    remediation: "تحقق من النطاق المسموح (Allowlist) واحظر عناوين localhost و169.254.169.254 والشبكات الخاصة.",
    cweId: "CWE-918",
    mitreId: "T1090",
    suggestedPatch:
      'if (isBlockedHost(parsedUrl.hostname)) throw new Error("Blocked private/loopback target");',
  },
];

export function runDeterministicCodeAudit(
  code: string,
  language: string
): {
  summary: string;
  findings: DeterministicCodeFinding[];
} {
  const lines = code.split(/\r?\n/);
  const findings: DeterministicCodeFinding[] = [];

  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;
    for (const rule of STATIC_SECURITY_RULES) {
      if (rule.pattern.test(rawLine)) {
        findings.push({
          line: idx + 1,
          severity: rule.severity,
          confidence: rule.confidence,
          issue: rule.issue,
          impact: rule.impact,
          remediation: rule.remediation,
          cweId: rule.cweId,
          mitreId: rule.mitreId,
          suggestedPatch: rule.suggestedPatch,
        });
      }
    }
  });

  const summary =
    findings.length > 0
      ? `رصد التحليل الثابت الحتمي (${language}) عدد ${findings.length} ملاحظة أمنية مرتبطة بأرقام الأسطر مع مقترحات تصحيح دفاعية فورية.`
      : `لم يرصد الفحص الحتمي السريع (${language}) أنماط مخاطر حرجة شائعة في الأسطر المقدمة؛ يُنصح بالمراجعة اليدوية للمنطق والأذونات.`;

  return { summary, findings: findings.slice(0, 40) };
}
