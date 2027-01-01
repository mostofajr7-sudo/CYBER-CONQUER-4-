import fs from "node:fs";
import path from "node:path";

export type DetectedReportType =
  | "nmap"
  | "nuclei"
  | "semgrep"
  | "trivy"
  | "nikto"
  | "ffuf"
  | "sqlmap"
  | "hydra"
  | "metasploit"
  | "unknown";

export interface InboxFileMeta {
  name: string;
  sizeBytes: number;
  modifiedAt: string;
  detectedTool: DetectedReportType;
}

export interface InboxFilePayload extends InboxFileMeta {
  content: string;
}

const INBOX_DIR = path.resolve(process.cwd(), ".conquer-inbox");
const ALLOWED_EXT = new Set([".xml", ".jsonl", ".json", ".txt", ".log"]);
const MAX_FILE_BYTES = 1024 * 1024; // 1 MB per report file
const MAX_FILES = 20;

export function detectReportFormat(filename: string, sample: string): DetectedReportType {
  const lowerName = filename.toLowerCase();
  const s = sample.slice(0, 4000);
  if (lowerName.includes("nmap") || /<nmaprun[\s>]/i.test(s) || /Nmap scan report for/i.test(s)) {
    return "nmap";
  }
  if (
    lowerName.includes("semgrep") ||
    (/"results"\s*:\s*\[/i.test(s) && /"check_id"\s*:/i.test(s))
  ) {
    return "semgrep";
  }
  if (
    lowerName.includes("trivy") ||
    (/"Results"\s*:\s*\[/i.test(s) && /"VulnerabilityID"\s*:/i.test(s))
  ) {
    return "trivy";
  }
  if (
    lowerName.includes("nikto") ||
    /-\s*Nikto\s+v\d/i.test(s) ||
    /"vulnerabilities"\s*:\s*\[\s*\{[^}]*"OSVDB"/i.test(s)
  ) {
    return "nikto";
  }
  if (
    lowerName.includes("nuclei") ||
    /"template-id"\s*:/i.test(s) ||
    /^\[[^\]]+\]\s+\[(?:http|dns|ssl|network|tcp|file)\]\s+\[(?:critical|high|medium|low|info)\]/im.test(s)
  ) {
    return "nuclei";
  }
  if (lowerName.includes("ffuf") || (/"results"\s*:\s*\[/i.test(s) && /"status"\s*:\s*\d{3}/i.test(s))) {
    return "ffuf";
  }
  if (lowerName.includes("sqlmap") || /Parameter:\s+\S+\s+\((?:GET|POST|COOKIE|HEADER)\)/i.test(s) || /boolean-based blind/i.test(s)) {
    return "sqlmap";
  }
  if (lowerName.includes("hydra") || /\[\d+\]\[(ssh|ftp|http|rdp|smb|mysql|postgres)\]/i.test(s)) {
    return "hydra";
  }
  if (lowerName.includes("msf") || lowerName.includes("metasploit") || /^\[\+\]\s+\d{1,3}(?:\.\d{1,3}){3}/m.test(s) || /auxiliary\//i.test(s)) {
    return "metasploit";
  }
  return "unknown";
}

function ensureInboxDir(): string {
  if (!fs.existsSync(INBOX_DIR)) {
    fs.mkdirSync(INBOX_DIR, { recursive: true });
  }
  return INBOX_DIR;
}

export function getInboxDirectoryDisplay(): string {
  return ".conquer-inbox/";
}

export function listInboxReportFiles(): InboxFileMeta[] {
  const dir = ensureInboxDir();
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: InboxFileMeta[] = [];

  for (const entry of entries) {
    if (results.length >= MAX_FILES) break;
    if (!entry.isFile() || entry.name.startsWith(".")) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (!ALLOWED_EXT.has(ext)) continue;

    const safeName = path.basename(entry.name);
    const fullPath = path.resolve(dir, safeName);
    if (!fullPath.startsWith(dir + path.sep)) continue;

    try {
      const stat = fs.lstatSync(fullPath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_FILE_BYTES) continue;
      const sampleFd = fs.openSync(fullPath, "r");
      const buf = Buffer.alloc(Math.min(2048, stat.size));
      fs.readSync(sampleFd, buf, 0, buf.length, 0);
      fs.closeSync(sampleFd);
      results.push({
        name: safeName,
        sizeBytes: stat.size,
        modifiedAt: stat.mtime.toISOString(),
        detectedTool: detectReportFormat(safeName, buf.toString("utf8")),
      });
    } catch {
      // Skip unreadable file safely
    }
  }

  return results.sort((a, b) => b.modifiedAt.localeCompare(a.modifiedAt));
}

export function readInboxReportFiles(requestedNames?: string[]): InboxFilePayload[] {
  const dir = ensureInboxDir();
  const available = listInboxReportFiles();
  const allowedSet =
    Array.isArray(requestedNames) && requestedNames.length > 0
      ? new Set(requestedNames.map((n) => path.basename(String(n))))
      : null;

  const payloads: InboxFilePayload[] = [];
  for (const meta of available) {
    if (allowedSet && !allowedSet.has(meta.name)) continue;
    const fullPath = path.resolve(dir, meta.name);
    if (!fullPath.startsWith(dir + path.sep)) continue;
    try {
      const stat = fs.lstatSync(fullPath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_FILE_BYTES) continue;
      const content = fs.readFileSync(fullPath, "utf8");
      payloads.push({
        ...meta,
        detectedTool: detectReportFormat(meta.name, content),
        content,
      });
    } catch {
      // Ignore transient read errors
    }
  }
  return payloads;
}
