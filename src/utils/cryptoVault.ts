import type { NmapHostRecord } from "../types/conquer";
import type {
  BaselineDriftItem,
  EncryptedBackupEnvelope,
} from "../types/expansion";
import { computeSha256Hex } from "./securityGuards";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(enc.encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts workspace JSON locally inside the browser using Web Crypto AES-GCM 256 + PBKDF2.
 * Passphrase never leaves the user's device.
 */
export async function encryptWorkspaceBackup(
  plaintextJson: string,
  passphrase: string
): Promise<EncryptedBackupEnvelope> {
  const iterations = 120000;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt, iterations);

  const enc = new TextEncoder();
  const data = enc.encode(plaintextJson);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv) },
      key,
      toArrayBuffer(data)
    )
  );
  const plaintextSha256 = await computeSha256Hex(plaintextJson);

  return {
    format: "CYBER_CONQUER4_VAULT_V1",
    algorithm: "AES-GCM-256",
    kdf: "PBKDF2-SHA256",
    iterations,
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(ciphertext),
    plaintextSha256,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Decrypts and integrity-verifies a CYBER CONQUER 4 AES-GCM backup envelope.
 */
export async function decryptWorkspaceBackup(
  envelope: EncryptedBackupEnvelope,
  passphrase: string
): Promise<{ plaintext: string; hashVerified: boolean }> {
  if (envelope.format !== "CYBER_CONQUER4_VAULT_V1") {
    throw new Error("صيغة ملف الخزنة غير مدعومة.");
  }
  const salt = base64ToBytes(envelope.saltBase64);
  const iv = base64ToBytes(envelope.ivBase64);
  const ciphertext = base64ToBytes(envelope.ciphertextBase64);
  const key = await deriveAesKey(passphrase, salt, envelope.iterations || 120000);

  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(ciphertext)
  );
  const plaintext = new TextDecoder().decode(decryptedBuffer);
  const checkHash = await computeSha256Hex(plaintext);
  return {
    plaintext,
    hashVerified: checkHash === envelope.plaintextSha256,
  };
}

/**
 * Deterministic Configuration Drift detector between a saved Nmap baseline and current hosts.
 */
export function computeBaselineDrift(
  baselineHosts: NmapHostRecord[],
  currentHosts: NmapHostRecord[]
): BaselineDriftItem[] {
  const drifts: BaselineDriftItem[] = [];
  const baseMap = new Map(baselineHosts.map((h) => [h.ip, h]));
  const curMap = new Map(currentHosts.map((h) => [h.ip, h]));

  currentHosts.forEach((cur) => {
    const base = baseMap.get(cur.ip);
    if (!base) {
      drifts.push({
        id: `drift-add-host-${cur.ip}`,
        hostIp: cur.ip,
        type: "added_host",
        severity: "high",
        detail: `مضيف جديد ظهر خارج خط الأساس: ${cur.ip}${
          cur.hostname ? ` (${cur.hostname})` : ""
        }`,
      });
      return;
    }

    const basePorts = new Map(
      base.ports.map((p) => [`${p.port}/${p.protocol}`, p])
    );
    const curPorts = new Map(
      cur.ports.map((p) => [`${p.port}/${p.protocol}`, p])
    );

    cur.ports.forEach((cp) => {
      const key = `${cp.port}/${cp.protocol}`;
      const bp = basePorts.get(key);
      if (!bp) {
        drifts.push({
          id: `drift-add-port-${cur.ip}-${key}`,
          hostIp: cur.ip,
          type: "added_port",
          severity: cp.riskLevel === "high" ? "high" : "medium",
          detail: `منفذ جديد مفتوح على ${cur.ip}: ${key} (${cp.service} ${cp.version})`,
        });
      } else if (
        bp.version.trim().toLowerCase() !== cp.version.trim().toLowerCase()
      ) {
        drifts.push({
          id: `drift-ver-${cur.ip}-${key}`,
          hostIp: cur.ip,
          type: "version_changed",
          severity: "medium",
          detail: `تغير إصدار الخدمة على ${cur.ip}:${key} من "${bp.version || "غير محدد"}" إلى "${cp.version || "غير محدد"}"`,
        });
      }
    });

    base.ports.forEach((bp) => {
      const key = `${bp.port}/${bp.protocol}`;
      if (!curPorts.has(key)) {
        drifts.push({
          id: `drift-rem-port-${cur.ip}-${key}`,
          hostIp: cur.ip,
          type: "removed_port",
          severity: "low",
          detail: `منفذ أُغلق أو لم يعد ظاهراً على ${cur.ip}: ${key} (${bp.service})`,
        });
      }
    });
  });

  baselineHosts.forEach((base) => {
    if (!curMap.has(base.ip)) {
      drifts.push({
        id: `drift-rem-host-${base.ip}`,
        hostIp: base.ip,
        type: "removed_host",
        severity: "low",
        detail: `مضيف كان ضمن خط الأساس ولم يعد يظهر: ${base.ip}`,
      });
    }
  });

  return drifts;
}

/**
 * Deterministic risk priority score (1..100) for Findings Prioritization.
 */
export function calculatePriorityScore(
  severity: "critical" | "high" | "medium" | "low" | "info",
  status: string,
  hasAssetEvidence: boolean
): number {
  const base =
    severity === "critical"
      ? 92
      : severity === "high"
      ? 76
      : severity === "medium"
      ? 52
      : severity === "low"
      ? 28
      : 10;
  const boost = hasAssetEvidence ? 6 : 0;
  const penalty =
    status === "false_positive"
      ? -base
      : status === "retest_passed" || status === "mitigated"
      ? -40
      : 0;
  return Math.max(0, Math.min(100, base + boost + penalty));
}
