import fs from "node:fs";
import path from "node:path";

/**
 * Persistent server-side local JSON storage (offline-first Kali Linux ready).
 * Stored inside `.conquer-data/` (no external DB required; optional SQLite/Postgres upgrade path).
 */
const DATA_DIR = path.resolve(process.cwd(), ".conquer-data");

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function readLocalJson<T>(filename: string, fallback: T): T {
  try {
    ensureDataDir();
    const safeName = path.basename(filename);
    const full = path.join(DATA_DIR, safeName);
    if (!fs.existsSync(full)) return fallback;
    const raw = fs.readFileSync(full, "utf8");
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function writeLocalJson<T>(filename: string, data: T): { ok: boolean; path: string; bytes: number } {
  ensureDataDir();
  const safeName = path.basename(filename);
  const full = path.join(DATA_DIR, safeName);
  const payload = JSON.stringify(data, null, 2);
  fs.writeFileSync(full, payload, "utf8");
  return { ok: true, path: `.conquer-data/${safeName}`, bytes: Buffer.byteLength(payload, "utf8") };
}

export function getStoreInfo(): {
  storeDir: string;
  files: Array<{ name: string; bytes: number; updatedAt: string }>;
} {
  ensureDataDir();
  const entries = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith(".json"))
    .map((name) => {
      const st = fs.statSync(path.join(DATA_DIR, name));
      return {
        name,
        bytes: st.size,
        updatedAt: st.mtime.toISOString(),
      };
    });
  return { storeDir: ".conquer-data/", files: entries };
}
