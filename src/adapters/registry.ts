import type { PentestAdapterId, PentestToolAdapter } from "../types/pentest";
import { ffufAdapter } from "./ffufAdapter";
import { hydraAdapter } from "./hydraAdapter";
import { metasploitAdapter } from "./metasploitAdapter";
import { niktoAdapter } from "./niktoAdapter";
import { nucleiAdapter } from "./nucleiAdapter";
import { semgrepAdapter } from "./semgrepAdapter";
import { sqlmapAdapter } from "./sqlmapAdapter";
import { trivyAdapter } from "./trivyAdapter";

/**
 * Pluggable Adapter Registry:
 * Swap or upgrade any single adapter module independently without modifying
 * CONQUER core governance, validation, or reporting engines.
 */
export const PENTEST_ADAPTER_REGISTRY: Record<
  PentestAdapterId,
  PentestToolAdapter
> = {
  metasploit: metasploitAdapter,
  hydra: hydraAdapter,
  sqlmap: sqlmapAdapter,
  ffuf: ffufAdapter,
  nuclei: nucleiAdapter,
  semgrep: semgrepAdapter,
  trivy: trivyAdapter,
  nikto: niktoAdapter,
};

export const PENTEST_ADAPTER_LIST: PentestToolAdapter[] = [
  nucleiAdapter,
  semgrepAdapter,
  trivyAdapter,
  niktoAdapter,
  ffufAdapter,
  sqlmapAdapter,
  hydraAdapter,
  metasploitAdapter,
];
