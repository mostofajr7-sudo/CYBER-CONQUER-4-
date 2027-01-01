import { readLocalJson, writeLocalJson } from "./platformStore.ts";
import { upsertKnowledgeDocs, type KnowledgeDocument } from "./ragEngine.ts";

export interface NormalizedVulnEntry {
  cveId: string;
  vendor: string;
  product: string;
  title: string;
  description: string;
  dateAdded: string;
  dueDate: string;
  requiredAction: string;
  knownRansomware: string;
  source: "CISA KEV" | "NVD" | "OSV" | "GHSA";
  references?: string[];
}

export interface VulnSourceStatus {
  source: "CISA KEV" | "NVD" | "OSV" | "GHSA";
  status: "ok" | "partial" | "failed" | "cached";
  count: number;
  lastCheckedAt: string;
  detail: string;
}

export interface VulnSyncHistoryEntry {
  timestamp: string;
  added: number;
  updated: number;
  unchanged: number;
  totalCatalog: number;
  sources: VulnSourceStatus[];
}

export interface PersistentVulnStore {
  lastSyncedAt: string | null;
  items: NormalizedVulnEntry[];
  history: VulnSyncHistoryEntry[];
  sources: VulnSourceStatus[];
}

const STORE_FILE = "vuln-intel-store.json";

export function loadVulnStore(): PersistentVulnStore {
  return readLocalJson<PersistentVulnStore>(STORE_FILE, {
    lastSyncedAt: null,
    items: [],
    history: [],
    sources: [],
  });
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 10000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        "User-Agent": "CYBER-CONQUER-4-MOSTAFA-CONTROL/2.0",
        ...(init.headers ?? {}),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function syncMultiSourceVulns(
  requestedSources: Array<"CISA KEV" | "NVD" | "OSV" | "GHSA"> = ["CISA KEV", "OSV", "GHSA", "NVD"]
): Promise<{
  store: PersistentVulnStore;
  latestSync: VulnSyncHistoryEntry;
  ragDocsUpdated: number;
}> {
  const current = loadVulnStore();
  const now = new Date().toISOString();
  const collected: NormalizedVulnEntry[] = [];
  const sourceStatuses: VulnSourceStatus[] = [];

  const tasks: Array<Promise<void>> = [];

  // 1. CISA KEV (Official Catalog)
  if (requestedSources.includes("CISA KEV")) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            {},
            11000
          );
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const json = (await resp.json()) as {
            vulnerabilities?: Array<Record<string, unknown>>;
          };
          const list = Array.isArray(json.vulnerabilities) ? json.vulnerabilities : [];
          const normalized: NormalizedVulnEntry[] = list
            .map((v) => ({
              cveId: String(v.cveID ?? ""),
              vendor: String(v.vendorProject ?? ""),
              product: String(v.product ?? ""),
              title: String(v.vulnerabilityName ?? ""),
              description: String(v.shortDescription ?? ""),
              dateAdded: String(v.dateAdded ?? ""),
              dueDate: String(v.dueDate ?? ""),
              requiredAction: String(v.requiredAction ?? ""),
              knownRansomware: String(v.knownRansomwareCampaignUse ?? "Unknown"),
              source: "CISA KEV" as const,
            }))
            .filter((v) => v.cveId)
            .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
            .slice(0, 60);
          collected.push(...normalized);
          sourceStatuses.push({
            source: "CISA KEV",
            status: "ok",
            count: normalized.length,
            lastCheckedAt: now,
            detail: `تمت المزامنة من المصدر الرسمي (${list.length} إجمالي الكتالوج).`,
          });
        } catch (err) {
          sourceStatuses.push({
            source: "CISA KEV",
            status: "failed",
            count: 0,
            lastCheckedAt: now,
            detail: err instanceof Error ? err.message : "network error",
          });
        }
      })()
    );
  }

  // 2. OSV.dev (Open Source Vulnerabilities API — npm/PyPI ecosystem sample query)
  if (requestedSources.includes("OSV")) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            "https://api.osv.dev/v1/query",
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ package: { name: "lodash", ecosystem: "npm" } }),
            },
            9000
          );
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const json = (await resp.json()) as {
            vulns?: Array<{
              id?: string;
              summary?: string;
              details?: string;
              published?: string;
              modified?: string;
              aliases?: string[];
            }>;
          };
          const list = Array.isArray(json.vulns) ? json.vulns : [];
          const normalized: NormalizedVulnEntry[] = list
            .slice(0, 12)
            .map((v) => ({
              cveId: v.aliases?.find((a) => a.startsWith("CVE-")) || String(v.id ?? ""),
              vendor: "OSV / npm",
              product: "ecosystem watch",
              title: String(v.summary ?? v.id ?? "OSV Advisory"),
              description: String(v.details ?? v.summary ?? "").slice(0, 260),
              dateAdded: String(v.published ?? v.modified ?? now).slice(0, 10),
              dueDate: "",
              requiredAction: "تحقق من تطابق الإصدار في ملفات الاعتماديات قبل افتراض التأثر.",
              knownRansomware: "Unknown",
              source: "OSV" as const,
            }))
            .filter((v) => v.cveId);
          collected.push(...normalized);
          sourceStatuses.push({
            source: "OSV",
            status: "ok",
            count: normalized.length,
            lastCheckedAt: now,
            detail: `مزامنة OSV.dev ناجحة (${normalized.length} سجل).`,
          });
        } catch (err) {
          sourceStatuses.push({
            source: "OSV",
            status: "failed",
            count: 0,
            lastCheckedAt: now,
            detail: err instanceof Error ? err.message : "network error",
          });
        }
      })()
    );
  }

  // 3. GitHub Security Advisories (Public API)
  if (requestedSources.includes("GHSA")) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            "https://api.github.com/advisories?per_page=12&type=reviewed",
            {
              headers: { Accept: "application/vnd.github+json" },
            },
            9000
          );
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const list = (await resp.json()) as Array<{
            ghsa_id?: string;
            cve_id?: string | null;
            summary?: string;
            description?: string;
            severity?: string;
            published_at?: string;
            html_url?: string;
          }>;
          const normalized: NormalizedVulnEntry[] = (Array.isArray(list) ? list : [])
            .map((v) => ({
              cveId: String(v.cve_id || v.ghsa_id || ""),
              vendor: "GitHub Advisories",
              product: String(v.severity ?? "reviewed"),
              title: String(v.summary ?? v.ghsa_id ?? "GHSA"),
              description: String(v.description ?? v.summary ?? "").slice(0, 260),
              dateAdded: String(v.published_at ?? now).slice(0, 10),
              dueDate: "",
              requiredAction: "راجع الإصدار المصاب والترقيع الرسمي في GHSA قبل أي تصنيف مؤكد.",
              knownRansomware: "Unknown",
              source: "GHSA" as const,
              references: v.html_url ? [v.html_url] : [],
            }))
            .filter((v) => v.cveId);
          collected.push(...normalized);
          sourceStatuses.push({
            source: "GHSA",
            status: "ok",
            count: normalized.length,
            lastCheckedAt: now,
            detail: `مزامنة GitHub Security Advisories ناجحة (${normalized.length} سجل).`,
          });
        } catch (err) {
          sourceStatuses.push({
            source: "GHSA",
            status: "failed",
            count: 0,
            lastCheckedAt: now,
            detail: err instanceof Error ? err.message : "network error",
          });
        }
      })()
    );
  }

  // 4. NVD CVE 2.0 (Recent public feed — respectful rate limit)
  if (requestedSources.includes("NVD")) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=12",
            {},
            9000
          );
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const json = (await resp.json()) as {
            vulnerabilities?: Array<{
              cve?: {
                id?: string;
                published?: string;
                descriptions?: Array<{ lang?: string; value?: string }>;
              };
            }>;
          };
          const list = Array.isArray(json.vulnerabilities) ? json.vulnerabilities : [];
          const normalized: NormalizedVulnEntry[] = list
            .map((entry) => {
              const c = entry.cve;
              const desc = c?.descriptions?.find((d) => d.lang === "en")?.value ?? "";
              return {
                cveId: String(c?.id ?? ""),
                vendor: "NVD",
                product: "CVE 2.0",
                title: String(c?.id ?? "NVD CVE"),
                description: desc.slice(0, 260),
                dateAdded: String(c?.published ?? now).slice(0, 10),
                dueDate: "",
                requiredAction: "طابق CPE/الإصدار مع أصول المختبر — وجود CVE وحده لا يثبت التأثر.",
                knownRansomware: "Unknown",
                source: "NVD" as const,
              };
            })
            .filter((v) => v.cveId);
          collected.push(...normalized);
          sourceStatuses.push({
            source: "NVD",
            status: "ok",
            count: normalized.length,
            lastCheckedAt: now,
            detail: `مزامنة NVD 2.0 ناجحة (${normalized.length} سجل).`,
          });
        } catch (err) {
          sourceStatuses.push({
            source: "NVD",
            status: "failed",
            count: 0,
            lastCheckedAt: now,
            detail: err instanceof Error ? err.message : "rate-limited / network error",
          });
        }
      })()
    );
  }

  await Promise.allSettled(tasks);

  // Deduplicate & track diffs (added / updated / unchanged)
  const existingMap = new Map<string, NormalizedVulnEntry>();
  for (const item of current.items) {
    existingMap.set(item.cveId.toUpperCase(), item);
  }

  let added = 0;
  let updated = 0;
  let unchanged = 0;

  for (const item of collected) {
    const key = item.cveId.toUpperCase();
    const prev = existingMap.get(key);
    if (!prev) {
      existingMap.set(key, item);
      added++;
    } else if (
      prev.description !== item.description ||
      prev.requiredAction !== item.requiredAction
    ) {
      existingMap.set(key, { ...prev, ...item });
      updated++;
    } else {
      unchanged++;
    }
  }

  const mergedItems = Array.from(existingMap.values())
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 160);

  const latestSync: VulnSyncHistoryEntry = {
    timestamp: now,
    added,
    updated,
    unchanged,
    totalCatalog: mergedItems.length,
    sources: sourceStatuses,
  };

  const nextStore: PersistentVulnStore = {
    lastSyncedAt: now,
    items: mergedItems,
    history: [latestSync, ...current.history].slice(0, 25),
    sources: sourceStatuses,
  };
  writeLocalJson(STORE_FILE, nextStore);

  // Inject top synced vulnerability summaries directly into Platform Knowledge Base & RAG!
  const ragDocs: KnowledgeDocument[] = mergedItems.slice(0, 20).map((v) => ({
    id: `vuln-feed-${v.cveId.toLowerCase().replace(/[^a-z0-9-]/g, "-")}`,
    title: `${v.cveId} — ${v.title.slice(0, 80)}`,
    category: "vuln_intel",
    source: `${v.source} (Auto-Updater Cache)`,
    updatedAt: now,
    version: v.dateAdded || "latest",
    status: "VERIFIED",
    tags: [v.cveId.toLowerCase(), v.vendor.toLowerCase(), v.product.toLowerCase(), v.source.toLowerCase()],
    content: `${v.description} | الإجراء المقترح: ${v.requiredAction} | تنبيه: وجود ${v.cveId} في قاعدة الاستخبارات لا يعني أن أصول المختبر متأثرة به دون تحقق من الإصدار والسياق والدليل.`,
  }));

  if (ragDocs.length > 0) {
    upsertKnowledgeDocs(ragDocs);
  }

  return { store: nextStore, latestSync, ragDocsUpdated: ragDocs.length };
}
