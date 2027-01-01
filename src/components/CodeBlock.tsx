import { useState } from "react";
import { Check, Copy, Terminal } from "lucide-react";

interface CodeBlockProps {
  code: string;
  label?: string;
  compact?: boolean;
}

export function CodeBlock({ code, label, compact = false }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback copy
      const textarea = document.createElement("textarea");
      textarea.value = code;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="rounded-lg border border-[#232834] bg-[#050608] overflow-hidden">
      {(label || !compact) && (
        <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#232834] bg-[#0A0C10]">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Terminal className="w-3.5 h-3.5 text-red-500 shrink-0" />
            <span className="font-mono" dir="ltr">
              {label ?? "kali@terminal"}
            </span>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium text-slate-300 hover:text-white hover:bg-white/5 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500"
            aria-label="نسخ الأمر"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-400">تم النسخ</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>نسخ</span>
              </>
            )}
          </button>
        </div>
      )}

      <div className="relative">
        {compact && !label && (
          <button
            type="button"
            onClick={handleCopy}
            className="absolute top-2.5 left-2.5 inline-flex items-center gap-1 px-2 py-1 rounded text-xs text-slate-400 hover:text-white bg-slate-900/90 border border-slate-800 transition-colors cursor-pointer"
            aria-label="نسخ الكود"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
          </button>
        )}
        <pre
          dir="ltr"
          className={`text-left font-mono text-[13px] leading-relaxed text-slate-200 overflow-x-auto ${
            compact ? "p-3.5 pr-4 pl-12" : "p-4"
          }`}
        >
          <code>{code}</code>
        </pre>
      </div>
    </div>
  );
}
