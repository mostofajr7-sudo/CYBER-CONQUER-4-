import React from "react";

export type ToolIconId =
  | "nmap"
  | "metasploit"
  | "hydra"
  | "sqlmap"
  | "ffuf"
  | "nuclei"
  | "zap"
  | "semgrep"
  | "trivy"
  | "nikto"
  | "checkov"
  | "mitre"
  | "vault"
  | "conquer_ai"
  | "gateway"
  | "chat"
  | "council"
  | "core"
  | "report"
  | "audit"
  | "terminal"
  | "kev"
  | "forensics"
  | "scope"
  | "validate"
  | "orchestrator"
  | "workflow"
  | "ops"
  | "matrix"
  | "kali";

interface ToolIconProps {
  id: ToolIconId;
  size?: "sm" | "md" | "lg";
  className?: string;
}

const SIZE_MAP = {
  sm: { box: "w-7 h-7 rounded-md", svg: "w-4 h-4" },
  md: { box: "w-9 h-9 rounded-lg", svg: "w-5 h-5" },
  lg: { box: "w-11 h-11 rounded-xl", svg: "w-6 h-6" },
};

const TONE_MAP: Record<ToolIconId, string> = {
  nmap: "bg-cyan-500/12 border-cyan-500/40 text-cyan-300",
  metasploit: "bg-sky-500/15 border-sky-500/45 text-sky-300",
  hydra: "bg-red-500/15 border-red-500/45 text-red-300",
  sqlmap: "bg-amber-500/15 border-amber-500/45 text-amber-300",
  ffuf: "bg-emerald-500/15 border-emerald-500/45 text-emerald-300",
  nuclei: "bg-cyan-500/15 border-cyan-500/45 text-cyan-300",
  zap: "bg-yellow-500/15 border-yellow-500/40 text-yellow-300",
  semgrep: "bg-teal-500/15 border-teal-500/40 text-teal-300",
  trivy: "bg-cyan-500/15 border-cyan-500/40 text-cyan-300",
  nikto: "bg-amber-500/15 border-amber-500/40 text-amber-300",
  checkov: "bg-blue-500/15 border-blue-500/40 text-blue-300",
  mitre: "bg-red-500/12 border-red-500/40 text-red-300",
  vault: "bg-cyan-500/15 border-cyan-500/45 text-cyan-300",
  conquer_ai: "bg-red-600/15 border-red-500/45 text-red-300",
  gateway: "bg-cyan-500/15 border-cyan-500/45 text-cyan-300",
  chat: "bg-sky-500/12 border-sky-500/40 text-sky-300",
  council: "bg-violet-500/15 border-violet-500/40 text-violet-300",
  core: "bg-cyan-500/15 border-red-500/40 text-cyan-300",
  report: "bg-slate-500/15 border-slate-500/40 text-slate-200",
  audit: "bg-emerald-500/12 border-emerald-500/40 text-emerald-300",
  terminal: "bg-cyan-500/15 border-cyan-500/50 text-cyan-300",
  kev: "bg-rose-500/15 border-rose-500/45 text-rose-300",
  forensics: "bg-indigo-500/15 border-indigo-500/40 text-indigo-300",
  scope: "bg-emerald-500/12 border-emerald-500/40 text-emerald-300",
  validate: "bg-amber-500/12 border-amber-500/40 text-amber-300",
  orchestrator: "bg-red-500/15 border-red-500/45 text-red-300",
  workflow: "bg-cyan-500/12 border-cyan-500/40 text-cyan-300",
  ops: "bg-emerald-500/12 border-emerald-500/40 text-emerald-300",
  matrix: "bg-cyan-500/12 border-cyan-500/40 text-cyan-300",
  kali: "bg-sky-500/15 border-sky-500/45 text-sky-300",
};

function renderGlyph(id: ToolIconId, cls: string) {
  switch (id) {
    case "nmap":
      // Network radar eye with satellite nodes
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M2 12s3.8-6 10-6 10 6 10 6-3.8 6-10 6-10-6-10-6Z" />
          <circle cx="12" cy="12" r="2.8" fill="currentColor" fillOpacity="0.25" />
          <circle cx="5" cy="6" r="1.2" fill="currentColor" stroke="none" />
          <circle cx="19" cy="6" r="1.2" fill="currentColor" stroke="none" />
          <path d="M6.2 6.8 8.4 8.2M17.8 6.8l-2.2 1.4" strokeWidth="1.3" />
        </svg>
      );

    case "metasploit":
      // Crisp Metasploit-style geometric shield with M monogram
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 2.5 4.5 5.6v6c0 4.8 3.2 8.7 7.5 10 4.3-1.3 7.5-5.2 7.5-10v-6L12 2.5Z" fill="currentColor" fillOpacity="0.16" />
          <path d="M8 15V9l4 3.8L16 9v6" strokeWidth="2" />
        </svg>
      );

    case "hydra":
      // Stylized triple-crest key/head symbol representing auth policy audit
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 19V7" />
          <path d="M12 12c-3.5 0-6-2.2-6-5.5 1.8 0 3.2.8 4 2" />
          <path d="M12 12c3.5 0 6-2.2 6-5.5-1.8 0-3.2.8-4 2" />
          <circle cx="12" cy="5.5" r="1.8" fill="currentColor" fillOpacity="0.3" />
          <circle cx="6" cy="6.5" r="1.1" fill="currentColor" stroke="none" />
          <circle cx="18" cy="6.5" r="1.1" fill="currentColor" stroke="none" />
          <path d="M8 19.5h8" />
        </svg>
      );

    case "nuclei":
      // Concentric radar / atom core representing Nuclei template parsing
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="2.2" fill="currentColor" fillOpacity="0.4" />
          <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(35 12 12)" />
          <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(-35 12 12)" />
        </svg>
      );

    case "sqlmap":
      // Stacked database cylinders with amber query mark
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <ellipse cx="12" cy="5.5" rx="7" ry="2.7" fill="currentColor" fillOpacity="0.2" />
          <path d="M5 5.5v13c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7v-13" />
          <path d="M5 10c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7" />
          <path d="M5 14.5c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7" />
          <path d="M10.2 12.6 8.8 14l1.4 1.4M13.8 12.6l1.4 1.4-1.4 1.4" strokeWidth="1.4" />
        </svg>
      );

    case "ffuf":
      // Crisp italic double-F fast discovery glyph
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
          <path d="M5.5 17 8 7h4.2M6.8 12h3.6" />
          <path d="M12.8 17 15.3 7h4.2M14.1 12h3.6" />
          <path d="M3.5 19.5h17" strokeWidth="1.3" strokeOpacity="0.45" />
        </svg>
      );

    case "zap":
      // Lightning bolt inside circular web ring
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="9" strokeOpacity="0.5" />
          <path d="M13 4.5 7.5 13h4.2l-.7 6.5 5.5-8.5h-4.2l.7-6.5Z" fill="currentColor" fillOpacity="0.28" />
        </svg>
      );

    case "semgrep":
      // Code brackets with scan dot
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <path d="m8 7-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14" />
        </svg>
      );

    case "trivy":
      // Container package hexagon
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 2.8 19.8 7.3v9.4L12 21.2 4.2 16.7V7.3L12 2.8Z" fill="currentColor" fillOpacity="0.14" />
          <path d="M12 8v8M8.5 11l3.5 2 3.5-2" />
        </svg>
      );

    case "nikto":
      // Web server globe shield
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="8.5" fill="currentColor" fillOpacity="0.12" />
          <path d="M3.5 12h17M12 3.5a12 12 0 0 0 0 17M12 3.5a12 12 0 0 1 0 17" />
        </svg>
      );

    case "checkov":
      // Isometric cube representing cloud & IaC security
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 2.8 20 7.4v9.2L12 21.2 4 16.6V7.4L12 2.8Z" fill="currentColor" fillOpacity="0.14" />
          <path d="M4 7.4 12 12l8-4.6M12 12v9.2" />
          <path d="m9 15 2 2 4-4" strokeWidth="1.6" />
        </svg>
      );

    case "mitre":
      // ATT&CK matrix shield
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3.5" y="4" width="17" height="16" rx="2.5" fill="currentColor" fillOpacity="0.12" />
          <path d="M3.5 9.5h17M3.5 14.5h17M9.2 4v16M14.8 4v16" />
        </svg>
      );

    case "vault":
      // Encrypted vault padlock with keyhole ring
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <rect x="4" y="10" width="16" height="10.5" rx="2.5" fill="currentColor" fillOpacity="0.16" />
          <path d="M8 10V7.5a4 4 0 1 1 8 0V10" />
          <circle cx="12" cy="15" r="1.6" fill="currentColor" />
        </svg>
      );

    case "conquer_ai":
      // Neural diamond processor
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 2.8 20.2 12 12 21.2 3.8 12 12 2.8Z" fill="currentColor" fillOpacity="0.18" />
          <circle cx="12" cy="12" r="2.6" fill="currentColor" />
          <path d="M12 6v3.4M12 14.6V18M6 12h3.4M14.6 12H18" />
        </svg>
      );

    case "gateway":
      // Multi-model orbiting router
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="3" fill="currentColor" fillOpacity="0.25" />
          <circle cx="5.5" cy="6.5" r="2" />
          <circle cx="18.5" cy="6.5" r="2" />
          <circle cx="12" cy="19" r="2" />
          <path d="m7.2 7.8 2.6 2.2M16.8 7.8l-2.6 2.2M12 15v2" />
        </svg>
      );

    case "chat":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4 5.5A2.5 2.5 0 0 1 6.5 3h11A2.5 2.5 0 0 1 20 5.5v8A2.5 2.5 0 0 1 17.5 16H10l-4.5 4v-4A2.5 2.5 0 0 1 4 13.5v-8Z" fill="currentColor" fillOpacity="0.15" />
          <path d="M8 8.5h8M8 12h5" />
        </svg>
      );

    case "council":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 4.5 4.8 17.5h14.4L12 4.5Z" fill="currentColor" fillOpacity="0.12" />
          <circle cx="12" cy="4.5" r="2" fill="currentColor" />
          <circle cx="4.8" cy="17.5" r="2" fill="currentColor" />
          <circle cx="19.2" cy="17.5" r="2" fill="currentColor" />
        </svg>
      );

    case "core":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="3" fill="currentColor" fillOpacity="0.3" />
          <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(30 12 12)" />
          <ellipse cx="12" cy="12" rx="9" ry="4" transform="rotate(-30 12 12)" />
        </svg>
      );

    case "report":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M6 3h8l4 4v14H6V3Z" fill="currentColor" fillOpacity="0.14" />
          <path d="M14 3v4h4M9 12h6M9 16h4" />
        </svg>
      );

    case "audit":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 3 5 6v5.5c0 4.6 3 8.4 7 9.5 4-1.1 7-4.9 7-9.5V6l-7-3Z" fill="currentColor" fillOpacity="0.15" />
          <path d="m9 12.2 2 2 4.2-4.4" strokeWidth="2" />
        </svg>
      );

    case "terminal":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="4.5" width="18" height="15" rx="2.5" fill="currentColor" fillOpacity="0.14" strokeWidth="1.7" />
          <path d="m7.5 9.5 3 2.5-3 2.5M12.5 14.5h4" />
        </svg>
      );

    case "kev":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 3.5 21 19H3L12 3.5Z" fill="currentColor" fillOpacity="0.18" />
          <path d="M12 9.5v4.5M12 16.8v.1" strokeWidth="2.1" />
        </svg>
      );

    case "forensics":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="10.5" cy="10.5" r="6" fill="currentColor" fillOpacity="0.14" />
          <path d="m15 15 5 5M8.5 10.5h4M10.5 8.5v4" />
        </svg>
      );

    case "scope":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="7.5" fill="currentColor" fillOpacity="0.12" />
          <circle cx="12" cy="12" r="2.2" fill="currentColor" />
          <path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3" />
        </svg>
      );

    case "validate":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="8.5" fill="currentColor" fillOpacity="0.14" />
          <path d="m8.2 12.2 2.6 2.6 5-5.3" strokeWidth="2" />
        </svg>
      );

    case "orchestrator":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="8" fill="currentColor" fillOpacity="0.12" />
          <circle cx="12" cy="12" r="4" />
          <circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none" />
          <path d="M12 2v4M12 18v4M2 12h4M18 12h4" />
        </svg>
      );

    case "workflow":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3.5" y="4" width="6" height="5" rx="1.2" fill="currentColor" fillOpacity="0.2" />
          <rect x="14.5" y="4" width="6" height="5" rx="1.2" />
          <rect x="9" y="15" width="6" height="5" rx="1.2" fill="currentColor" fillOpacity="0.2" />
          <path d="M9.5 6.5h5M17.5 9v2.5H6.5V9M12 11.5V15" />
        </svg>
      );

    case "ops":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <path d="M3 12h4l2.3-5.5L13.5 18l2.5-6H21" />
        </svg>
      );

    case "matrix":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3.5" y="3.5" width="5" height="5" rx="1" fill="currentColor" fillOpacity="0.25" />
          <rect x="9.5" y="3.5" width="5" height="5" rx="1" />
          <rect x="15.5" y="3.5" width="5" height="5" rx="1" fill="currentColor" fillOpacity="0.25" />
          <rect x="3.5" y="9.5" width="5" height="5" rx="1" />
          <rect x="9.5" y="9.5" width="5" height="5" rx="1" fill="currentColor" fillOpacity="0.25" />
          <rect x="15.5" y="9.5" width="5" height="5" rx="1" />
          <rect x="3.5" y="15.5" width="5" height="5" rx="1" fill="currentColor" fillOpacity="0.25" />
          <rect x="9.5" y="15.5" width="5" height="5" rx="1" />
          <rect x="15.5" y="15.5" width="5" height="5" rx="1" fill="currentColor" fillOpacity="0.25" />
        </svg>
      );

    case "kali":
      return (
        <svg viewBox="0 0 24 24" fill="none" className={cls} stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4 16.5c2-4.5 5.5-8.5 11.5-10.5 2-.6 3.5-.5 4.5.3-2 1.2-3.5 3-4.2 5 1.8.2 3.2 1.2 4 2.8-2.5-.2-4.5.4-6.2 1.9C11.4 18 8 18.8 4 16.5Z" fill="currentColor" fillOpacity="0.18" />
          <circle cx="15.2" cy="9.2" r="0.9" fill="currentColor" stroke="none" />
        </svg>
      );
  }
}

export function ToolIcon({ id, size = "md", className = "" }: ToolIconProps) {
  const s = SIZE_MAP[size];
  const tone = TONE_MAP[id];
  return (
    <span
      className={`inline-flex items-center justify-center border shrink-0 ${s.box} ${tone} ${className}`}
      aria-hidden="true"
    >
      {renderGlyph(id, s.svg)}
    </span>
  );
}
