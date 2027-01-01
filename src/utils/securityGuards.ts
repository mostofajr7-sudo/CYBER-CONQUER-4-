import type {
  ExtractedIoc,
  NmapHostRecord,
  NmapPortRecord,
  NormalizedLogEntry,
  ParsedYamlScope,
  ScopeCheckResult,
} from "../types/conquer";

/**
 * Deterministic Secret & Session Token Redactor (independent of LLM)
 */
export function redactSecrets(input: string): {
  redacted: string;
  count: number;
} {
  let count = 0;
  let out = input;

  const patterns: Array<[RegExp, string]> = [
    [/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, "$1[REDACTED_TOKEN]"],
    [/(Cookie:\s*)[^\r\n]+/gi, "$1[REDACTED_COOKIE]"],
    [/(Set-Cookie:\s*[^=]+=)[^;\r\n]+/gi, "$1[REDACTED_SESSION]"],
    [/(Authorization:\s*)[^\r\n]+/gi, "$1[REDACTED_AUTH]"],
    [/(AIza[0-9A-Za-z\-_]{20,})/g, "[REDACTED_GOOGLE_API_KEY]"],
    [/(AQ\.[0-9A-Za-z\-_]{20,})/g, "[REDACTED_API_KEY]"],
    [/(sk-[A-Za-z0-9]{16,})/g, "[REDACTED_SECRET_KEY]"],
    [
      /((?:password|passwd|pwd|api_key|apikey|secret|token)\s*[:=]\s*["']?)([^"'\s\r\n;,}]+)/gi,
      "$1[REDACTED_VALUE]",
    ],
  ];

  for (const [regex, replacement] of patterns) {
    out = out.replace(regex, (...args) => {
      count += 1;
      const match = args[0] as string;
      return match.replace(regex, replacement);
    });
  }

  return { redacted: out, count };
}

/**
 * Independent YAML Scope Parser (no external dependency, safe subset parser)
 */
export function parseScopeYaml(yamlText: string): ParsedYamlScope {
  const result: ParsedYamlScope = {
    engagement: "",
    authorizedBy: "",
    validFrom: "",
    validUntil: "",
    workingHours: "",
    allowedTargets: [],
    deniedTargets: [],
    allowedCommandPrefixes: [],
    blockShellChaining: true,
    parseErrors: [],
  };

  let activeList:
    | "allowedTargets"
    | "deniedTargets"
    | "allowedCommandPrefixes"
    | null = null;

  const lines = yamlText.split(/\r?\n/);
  lines.forEach((rawLine, index) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) return;

    if (trimmed.startsWith("- ")) {
      if (!activeList) {
        result.parseErrors.push(
          `سطر ${index + 1}: عنصر قائمة غير مرتبط بقسم صالح.`
        );
        return;
      }
      const val = trimmed.slice(2).trim().replace(/^["']|["']$/g, "");
      if (val) result[activeList].push(val);
      return;
    }

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) {
      result.parseErrors.push(`سطر ${index + 1}: صيغة YAML غير صالحة.`);
      return;
    }

    const key = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const val = trimmed
      .slice(colonIdx + 1)
      .trim()
      .replace(/^["']|["']$/g, "");

    if (key === "allowed_targets") {
      activeList = "allowedTargets";
      return;
    }
    if (key === "denied_targets") {
      activeList = "deniedTargets";
      return;
    }
    if (key === "allowed_command_prefixes") {
      activeList = "allowedCommandPrefixes";
      return;
    }

    activeList = null;
    if (key === "engagement") result.engagement = val;
    else if (key === "authorized_by") result.authorizedBy = val;
    else if (key === "valid_from") result.validFrom = val;
    else if (key === "valid_until") result.validUntil = val;
    else if (key === "working_hours") result.workingHours = val;
    else if (key === "block_shell_chaining") {
      result.blockShellChaining = val.toLowerCase() !== "false";
    }
  });

  return result;
}

function ipToInt(ip: string): number | null {
  const parts = ip.split(".").map((p) => Number(p));
  if (
    parts.length !== 4 ||
    parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)
  ) {
    return null;
  }
  return (
    ((parts[0] << 24) >>> 0) +
    ((parts[1] << 16) >>> 0) +
    ((parts[2] << 8) >>> 0) +
    (parts[3] >>> 0)
  );
}

function matchTargetRule(target: string, rule: string): boolean {
  const t = target.trim().toLowerCase();
  const r = rule.trim().toLowerCase();
  if (!t || !r) return false;

  if (r.includes("/")) {
    const [base, prefixStr] = r.split("/");
    const bits = Number(prefixStr);
    const tInt = ipToInt(t);
    const bInt = ipToInt(base);
    if (tInt !== null && bInt !== null && bits >= 0 && bits <= 32) {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (tInt & mask) === (bInt & mask);
    }
  }

  if (r.startsWith("*.")) {
    const root = r.slice(2);
    return t === root || t.endsWith(`.${root}`);
  }

  return t === r || t.includes(r);
}

export function extractTargetsFromInput(input: string): string[] {
  const targets = new Set<string>();
  const ipMatches = input.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g);
  ipMatches?.forEach((ip) => targets.add(ip));

  const domainMatches = input.match(
    /\b(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?/g
  );
  domainMatches?.forEach((m) => {
    const clean = m
      .replace(/^https?:\/\//i, "")
      .replace(/:\d+$/, "")
      .replace(/\/.*$/, "")
      .toLowerCase();
    if (!/^\d+(?:\.\d+)+$/.test(clean) && !/\.(sh|py|xml|txt|yaml|yml|json|md|log|conf)$/i.test(clean)) {
      targets.add(clean);
    }
  });

  return Array.from(targets);
}

/**
 * Independent Scope Checker — completely outside LLM control
 */
export function evaluateIndependentScope(
  inputCommandOrTarget: string,
  yamlScope: ParsedYamlScope,
  referenceDate: Date = new Date()
): ScopeCheckResult {
  const checks: ScopeCheckResult["checks"] = [];
  const trimmed = inputCommandOrTarget.trim();
  const extractedTargets = extractTargetsFromInput(trimmed);
  const ts = referenceDate.toISOString();

  // 1. YAML syntax integrity
  if (yamlScope.parseErrors.length > 0) {
    checks.push({
      rule: "صحة ملف YAML",
      passed: false,
      detail: yamlScope.parseErrors[0],
    });
    return {
      allowed: false,
      decision: "deny",
      reason: "فشل تحليل ملف نطاق YAML — تم الإغلاق الآمن (Fail-Closed).",
      extractedTargets,
      checks,
      timestamp: ts,
    };
  }
  checks.push({
    rule: "صحة ملف YAML",
    passed: true,
    detail: "تمت قراءة قواعد النطاق بنجاح.",
  });

  // 2. Date window check
  if (yamlScope.validFrom && yamlScope.validUntil) {
    const start = new Date(`${yamlScope.validFrom}T00:00:00Z`).getTime();
    const end = new Date(`${yamlScope.validUntil}T23:59:59Z`).getTime();
    const now = referenceDate.getTime();
    const dateOk =
      !Number.isNaN(start) && !Number.isNaN(end) && now >= start && now <= end;
    checks.push({
      rule: "صلاحية المدة الزمنية",
      passed: dateOk,
      detail: dateOk
        ? `ضمن الفترة ${yamlScope.validFrom} → ${yamlScope.validUntil}`
        : `خارج الفترة المصرح بها (${yamlScope.validFrom} → ${yamlScope.validUntil})`,
    });
    if (!dateOk) {
      return {
        allowed: false,
        decision: "deny",
        reason: "انتهت أو لم تبدأ بعد الفترة الزمنية المصرح بها في ملف YAML.",
        extractedTargets,
        checks,
        timestamp: ts,
      };
    }
  }

  // 3. Working hours check
  if (/^\d{2}:\d{2}-\d{2}:\d{2}$/.test(yamlScope.workingHours)) {
    const [fromH, toH] = yamlScope.workingHours.split("-");
    const curMinutes =
      referenceDate.getHours() * 60 + referenceDate.getMinutes();
    const [fh, fm] = fromH.split(":").map(Number);
    const [th, tm] = toH.split(":").map(Number);
    const minM = fh * 60 + fm;
    const maxM = th * 60 + tm;
    const hoursOk = curMinutes >= minM && curMinutes <= maxM;
    checks.push({
      rule: "ساعات العمل المسموحة",
      passed: hoursOk,
      detail: hoursOk
        ? `الوقت الحالي ضمن ساعات العمل (${yamlScope.workingHours})`
        : `خارج ساعات العمل (${yamlScope.workingHours})`,
    });
    if (!hoursOk) {
      return {
        allowed: false,
        decision: "deny",
        reason: `التنفيذ مرفوض خارج ساعات العمل المحددة (${yamlScope.workingHours}).`,
        extractedTargets,
        checks,
        timestamp: ts,
      };
    }
  }

  // 4. Unsafe shell chaining detection
  if (yamlScope.blockShellChaining) {
    const hasChaining =
      /(?:;|&&|\|\||\$\(|`|\|\s*(?:bash|sh|zsh|nc|python3?))/.test(trimmed);
    checks.push({
      rule: "منع تمرير الأوامر المتسلسلة",
      passed: !hasChaining,
      detail: hasChaining
        ? "تم رصد رموز تسلسل/حقن أوامر غير آمنة (;, &&, ||, `, $())"
        : "لا توجد رموز تسلسل خطرة.",
    });
    if (hasChaining) {
      return {
        allowed: false,
        decision: "deny",
        reason: "تم حظر الأمر لاحتوائه على تسلسل أوامر (Shell Chaining) غير آمن.",
        extractedTargets,
        checks,
        timestamp: ts,
      };
    }
  }

  // 5. Deny list check (always wins)
  const lowerInput = trimmed.toLowerCase();
  for (const deny of yamlScope.deniedTargets) {
    const d = deny.toLowerCase();
    const hitTarget = extractedTargets.some((t) => matchTargetRule(t, d));
    const hitText = d && lowerInput.includes(d);
    if (hitTarget || hitText) {
      checks.push({
        rule: "قائمة المنع الصريحة",
        passed: false,
        detail: `تعارض مع القاعدة المحظورة: ${deny}`,
      });
      return {
        allowed: false,
        decision: "deny",
        reason: `محظور بواسطة قائمة المنع (Deny Rule): ${deny}`,
        extractedTargets,
        checks,
        timestamp: ts,
      };
    }
  }
  checks.push({
    rule: "قائمة المنع الصريحة",
    passed: true,
    detail: "لا يوجد تعارض مع أي هدف محظور.",
  });

  // 6. Command prefix check (when input looks like a command)
  const firstToken = trimmed.split(/\s+/)[0]?.toLowerCase() ?? "";
  const isCommand =
    /^(sudo|nmap|curl|dig|whois|openssl|ss|nikto|gobuster|ffuf|httpx|subfinder|python3|rm|chmod|iptables|nc)\b/.test(
      firstToken
    );
  if (isCommand && yamlScope.allowedCommandPrefixes.length > 0) {
    const prefixOk = yamlScope.allowedCommandPrefixes.some((p) =>
      lowerInput.startsWith(p.trim().toLowerCase())
    );
    checks.push({
      rule: "بادئات الأوامر المسموحة",
      passed: prefixOk,
      detail: prefixOk
        ? "بادئة الأمر مطابقة للسياسة المعتمدة."
        : `البادئة "${firstToken}" غير مصرح بها في allowed_command_prefixes.`,
    });
    if (!prefixOk) {
      return {
        allowed: false,
        decision: "deny",
        reason: `الأمر يبدأ بـ "${firstToken}" وهو خارج قائمة بادئات الأوامر المصرح بها.`,
        extractedTargets,
        checks,
        timestamp: ts,
      };
    }
  }

  // 7. Allow scope validation
  if (extractedTargets.length === 0) {
    checks.push({
      rule: "استخراج الأهداف",
      passed: false,
      detail: "لم يُعثر على نطاق أو عنوان IP صريح للتحقق منه.",
    });
    return {
      allowed: false,
      decision: "deny",
      reason: "لا يوجد هدف محدد داخل المدخل — يتطلب هدفاً مصرحاً به.",
      extractedTargets,
      checks,
      timestamp: ts,
    };
  }

  const outOfScope = extractedTargets.filter(
    (t) => !yamlScope.allowedTargets.some((rule) => matchTargetRule(t, rule))
  );

  if (outOfScope.length > 0) {
    checks.push({
      rule: "النطاق المسموح (Allow Scope)",
      passed: false,
      detail: `أهداف خارج النطاق: ${outOfScope.join(", ")}`,
    });
    return {
      allowed: false,
      decision: "deny",
      reason: `تم رفض العملية لأن الهدف (${outOfScope.join(", ")}) خارج النطاق المسموح.`,
      extractedTargets,
      checks,
      timestamp: ts,
    };
  }

  checks.push({
    rule: "النطاق المسموح (Allow Scope)",
    passed: true,
    detail: `جميع الأهداف (${extractedTargets.join(", ")}) مصرح بها.`,
  });

  return {
    allowed: true,
    decision: "allow",
    reason: "تم التحقق من جميع ضوابط النطاق والتوقيت والأوامر بنجاح.",
    extractedTargets,
    checks,
    timestamp: ts,
  };
}

function classifyPortRisk(
  port: number,
  service: string,
  version: string
): { riskLevel: "low" | "medium" | "high"; riskNote: string } {
  const s = service.toLowerCase();
  const v = version.toLowerCase();
  if ([21, 23, 445, 3389, 5900].includes(port) || /telnet|ftp|rdp|vnc/.test(s)) {
    return {
      riskLevel: "high",
      riskNote: "خدمة حساسة أو غير مشفرة يُفضّل عزلها أو تقييد الوصول لها.",
    };
  }
  if (
    [3306, 5432, 6379, 27017, 9200, 1433].includes(port) ||
    /mysql|postgres|redis|mongo|elastic/.test(s)
  ) {
    return {
      riskLevel: "high",
      riskNote: "خدمة قاعدة بيانات مكشوفة — تحقق من عزل الشبكة (Segmentation).",
    };
  }
  if (
    [22, 80, 8080, 8443].includes(port) ||
    /http|ssh/.test(s) ||
    /1\.18|2\.4\.49|7\.4/.test(v)
  ) {
    return {
      riskLevel: "medium",
      riskNote: "خدمة تتطلب مراجعة الإصدار وتفعيل التشفير ورؤوس الحماية.",
    };
  }
  return {
    riskLevel: "low",
    riskNote: "خدمة اعتيادية — تحقق من ضرورة استمرار تشغيلها.",
  };
}

/**
 * Deterministic Nmap Parser (supports BOTH Nmap XML and normal text output)
 */
export function parseNmapOutput(raw: string): NmapHostRecord[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  // Attempt XML parsing first
  if (trimmed.startsWith("<") && trimmed.includes("<host")) {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(trimmed, "text/xml");
      const hostEls = Array.from(doc.querySelectorAll("host"));
      return hostEls.map((el, idx) => {
        const ip =
          el.querySelector("address[addrtype='ipv4']")?.getAttribute("addr") ??
          el.querySelector("address")?.getAttribute("addr") ??
          `unknown-${idx + 1}`;
        const hostname =
          el.querySelector("hostname")?.getAttribute("name") ?? "";
        const status =
          el.querySelector("status")?.getAttribute("state") ?? "up";
        const osGuess =
          el.querySelector("osmatch")?.getAttribute("name") ?? "غير محدد";
        const portEls = Array.from(el.querySelectorAll("ports > port"));
        const ports: NmapPortRecord[] = portEls.map((pEl) => {
          const port = Number(pEl.getAttribute("portid") ?? 0);
          const protocol =
            pEl.getAttribute("protocol") === "udp" ? "udp" : "tcp";
          const state =
            pEl.querySelector("state")?.getAttribute("state") ?? "unknown";
          const svcEl = pEl.querySelector("service");
          const service = svcEl?.getAttribute("name") ?? "unknown";
          const version = [
            svcEl?.getAttribute("product"),
            svcEl?.getAttribute("version"),
          ]
            .filter(Boolean)
            .join(" ");
          const risk = classifyPortRisk(port, service, version);
          return { port, protocol, state, service, version, ...risk };
        });

        const highestRisk: "low" | "medium" | "high" = ports.some(
          (p) => p.riskLevel === "high"
        )
          ? "high"
          : ports.some((p) => p.riskLevel === "medium")
          ? "medium"
          : "low";

        return {
          id: `nmap-${ip}-${idx}`,
          ip,
          hostname,
          status,
          osGuess,
          ports,
          highestRisk,
        };
      });
    } catch {
      // fall through to text parser
    }
  }

  // Standard Nmap text output parser
  const hosts: NmapHostRecord[] = [];
  const blocks = trimmed.split(/(?=Nmap scan report for\s+)/i);
  blocks.forEach((block, idx) => {
    const headerMatch = block.match(/Nmap scan report for\s+([^\r\n]+)/i);
    if (!headerMatch) return;
    const header = headerMatch[1].trim();
    const ipParen = header.match(/^([^\s(]+)\s+\(([^)]+)\)$/);
    const hostname = ipParen ? ipParen[1] : "";
    const ip = ipParen ? ipParen[2] : header;

    const osMatch = block.match(/(?:OS details|Running):\s*([^\r\n]+)/i);
    const ports: NmapPortRecord[] = [];

    const lines = block.split(/\r?\n/);
    for (const line of lines) {
      const m = line.match(
        /^(\d+)\/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i
      );
      if (m) {
        const port = Number(m[1]);
        const protocol = m[2].toLowerCase() === "udp" ? "udp" : "tcp";
        const state = m[3];
        const service = m[4];
        const version = (m[5] ?? "").trim();
        const risk = classifyPortRisk(port, service, version);
        ports.push({ port, protocol, state, service, version, ...risk });
      }
    }

    const highestRisk: "low" | "medium" | "high" = ports.some(
      (p) => p.riskLevel === "high"
    )
      ? "high"
      : ports.some((p) => p.riskLevel === "medium")
      ? "medium"
      : "low";

    hosts.push({
      id: `nmap-${ip}-${idx}`,
      ip,
      hostname,
      status: /Host is up/i.test(block) ? "up" : "unknown",
      osGuess: osMatch ? osMatch[1].trim() : "غير محدد",
      ports,
      highestRisk,
    });
  });

  return hosts;
}

/**
 * Deterministic IOC extractor
 */
export function extractIocs(raw: string): ExtractedIoc[] {
  const seen = new Set<string>();
  const out: ExtractedIoc[] = [];

  const pushUnique = (type: ExtractedIoc["type"], value: string) => {
    const key = `${type}:${value.toLowerCase()}`;
    if (!seen.has(key) && value.length > 2) {
      seen.add(key);
      out.push({ type, value });
    }
  };

  raw.match(/\b[a-fA-F0-9]{64}\b/g)?.forEach((h) => pushUnique("hash", h));
  raw.match(/\b[a-fA-F0-9]{40}\b/g)?.forEach((h) => pushUnique("hash", h));
  raw.match(/\b[a-fA-F0-9]{32}\b/g)?.forEach((h) => pushUnique("hash", h));
  raw.match(/https?:\/\/[^\s"'<>]+/gi)?.forEach((u) => pushUnique("url", u));
  raw
    .match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)
    ?.forEach((ip) => pushUnique("ip", ip));
  raw
    .match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/gi)
    ?.forEach((em) => pushUnique("email", em));
  raw
    .match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|local|internal|ru|cn|xyz|top|info)\b/gi)
    ?.forEach((d) => pushUnique("domain", d));

  return out.slice(0, 40);
}

/**
 * Deterministic Log Normalizer & Timeline Builder
 */
export function normalizeLogs(rawLogs: string): NormalizedLogEntry[] {
  const lines = rawLogs
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  return lines.slice(0, 200).map((line, idx) => {
    const tsMatch = line.match(
      /(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/
    );
    const timestamp = tsMatch ? tsMatch[1] : `سطر #${idx + 1}`;
    const lower = line.toLowerCase();

    const isAlert =
      /failed password|invalid user|sql|injection|unauthorized|403|401|brute|denied|sudo.*failed|segfault|malware|suspicious/.test(
        lower
      );
    const isError = /error|crit|fatal|exception|timeout|refused/.test(lower);
    const isWarn = /warn|retry|deprecated|expired|mismatch/.test(lower);

    const level: NormalizedLogEntry["level"] = isAlert
      ? "ALERT"
      : isError
      ? "ERROR"
      : isWarn
      ? "WARN"
      : "INFO";

    const srcMatch = line.match(/\b(sshd|nginx|apache|sudo|systemd|kernel|postgres|mysqld|auth|ufw|firewall)\b/i);
    const source = srcMatch ? srcMatch[1].toLowerCase() : "system";

    let eventType = "نشاط اعتيادي";
    if (/failed password|invalid user/.test(lower)) eventType = "فشل مصادقة";
    else if (/accepted password|session opened/.test(lower))
      eventType = "نجاح دخول";
    else if (/403|401|unauthorized|denied/.test(lower))
      eventType = "رفض صلاحية";
    else if (/sudo/.test(lower)) eventType = "استخدام صلاحيات مرتفعة";
    else if (/ufw|firewall|block/.test(lower)) eventType = "حدث جدار ناري";
    else if (/sql|injection|xss/.test(lower)) eventType = "محاولة إدخال مشبوهة";

    return {
      id: `log-${idx}-${Date.now()}`,
      timestamp,
      level,
      source,
      eventType,
      message: redactSecrets(line).redacted,
      anomaly: isAlert || isError,
    };
  });
}

/**
 * Real Browser Web Crypto SHA-256 hash for Chain of Custody integrity
 */
export async function computeSha256Hex(content: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(content);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}
