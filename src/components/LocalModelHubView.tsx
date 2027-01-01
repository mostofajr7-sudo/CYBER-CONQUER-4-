import { useState } from "react";
import {
  CheckSquare,
  Download,
  FolderTree,
  HardDrive,
  Plug,
  Square,
} from "lucide-react";
import {
  CONQUER_PROJECT_TREE,
  PLUGIN_MANIFESTS,
} from "../data/conquerKnowledge";
import { CONQUER_V4_INFO } from "../types/conquer";
import { CodeBlock } from "./CodeBlock";

const INITIAL_CHECKLIST = [
  {
    id: "chk-dl",
    text: "تنزيل ملف conquer-v4-deep.Q4_K_M.gguf (0.918 GB) إلى جهاز Windows أو Kali",
    done: false,
  },
  {
    id: "chk-sha",
    text: "مطابقة بصمة SHA-256 كاملة قبل التسجيل في Ollama",
    done: false,
  },
  {
    id: "chk-keep",
    text: "تسجيل النموذج باسم conquer4-v4 مع إبقاء conquer:latest دون تعديل",
    done: false,
  },
  {
    id: "chk-mitre",
    text: "اختبار Golden Set لقياس تحسّن ربط MITRE ATT&CK وتصنيف الخطورة",
    done: false,
  },
  {
    id: "chk-bilingual",
    text: "تقييم جودة الإجابات المزدوجة (العربية / الإنجليزية) دون اختلاق ثغرات",
    done: false,
  },
  {
    id: "chk-scope",
    text: "التأكد من رفض الطلبات الخارجة عن النطاق عند الربط بجسر 127.0.0.1:11434",
    done: false,
  },
];

export function LocalModelHubView() {
  const [checklist, setChecklist] = useState(INITIAL_CHECKLIST);

  const toggleCheck = (id: string) => {
    setChecklist((prev) =>
      prev.map((item) => (item.id === id ? { ...item, done: !item.done } : item))
    );
  };

  const ollamaTestSnippet = `curl http://127.0.0.1:11434/api/generate -d '{
  "model": "${CONQUER_V4_INFO.ollamaModelName}",
  "prompt": "Explain why an open port in Nmap alone does not confirm a vulnerability. Reply in Arabic and English.",
  "stream": false
}'`;

  return (
    <div className="space-y-6">
      {/* Architecture Policy Notice */}
      <section className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-4 text-xs text-amber-100 space-y-1">
        <div className="font-bold">سياسة المعمارية الحالية: خيار ثانوي فقط (Legacy Optional)</div>
        <p className="text-amber-200/85 leading-relaxed">
          المسار الأساسي في <strong>CYBER CONQUER 4 — MOSTAFA CONTROL</strong> هو التوجيه متعدد النماذج (Model-Agnostic Router) مع قاعدة المعرفة المحلية وRAG واستدعاء الأدوات.
          تم الإبقاء على إعدادات GGUF / QLoRA / Ollama القديمة هنا كخيار ثانوي اختياري للبيئات المعزولة فقط دون حذف أي ملفات من القرص.
        </p>
      </section>

      {/* V4 Deep Identity Card */}
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 border-b border-[#232834] pb-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-red-500" />
              <h2 className="text-base font-bold text-white">
                خيار ثانوي: حزمة التشغيل المحلية — {CONQUER_V4_INFO.version}
              </h2>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed max-w-2xl">
              مخصصة للعمل المحلي والبيئات المعزولة (Air-Gapped) عبر Ollama دون
              إرسال بيانات لخدمات خارجية. يتم إنشاء{" "}
              <span className="font-mono text-red-300" dir="ltr">
                {CONQUER_V4_INFO.ollamaModelName}
              </span>{" "}
              مع الإبقاء على{" "}
              <span className="font-mono text-slate-200" dir="ltr">
                {CONQUER_V4_INFO.preserveLegacyModel}
              </span>{" "}
              سليماً.
            </p>
          </div>

          <div className="flex flex-wrap gap-2 shrink-0">
            <a
              href="/api/conquer/download-v4?kind=modelfile"
              download="Modelfile.conquer4-v4"
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-200 text-xs font-medium whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-red-400" />
              <span>Modelfile</span>
            </a>
            <a
              href="/api/conquer/download-v4?kind=ps1"
              download="setup-conquer4-v4.ps1"
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[#232834] bg-[#050608] hover:border-red-500/50 text-slate-200 text-xs font-medium whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-red-400" />
              <span>Windows .ps1</span>
            </a>
            <a
              href="/api/conquer/download-v4?kind=sh"
              download="setup-conquer4-v4.sh"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Kali / Linux .sh</span>
            </a>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 text-xs">
          <div className="rounded-lg border border-[#232834] bg-[#050608] p-3.5 space-y-1">
            <div className="text-[11px] text-slate-500">ملف GGUF الأساسي</div>
            <div className="font-mono text-white text-[11px] break-all" dir="ltr">
              {CONQUER_V4_INFO.ggufFile}
            </div>
            <div className="text-[11px] font-mono text-red-400">
              {CONQUER_V4_INFO.sizeGb}
            </div>
          </div>

          <div className="rounded-lg border border-[#232834] bg-[#050608] p-3.5 space-y-1">
            <div className="text-[11px] text-slate-500">النموذج الأساسي</div>
            <div className="font-mono text-white text-[11px]" dir="ltr">
              {CONQUER_V4_INFO.baseModel}
            </div>
            <div className="text-[11px] text-slate-400">
              {CONQUER_V4_INFO.datasetSamples} عينة تدريب ({CONQUER_V4_INFO.datasetDate})
            </div>
          </div>

          <div className="rounded-lg border border-[#232834] bg-[#050608] p-3.5 space-y-1 md:col-span-2">
            <div className="text-[11px] text-slate-500">
              البصمة الموثقة SHA-256 (Google Drive Verified)
            </div>
            <div className="font-mono text-emerald-300 text-[11px] break-all" dir="ltr">
              {CONQUER_V4_INFO.sha256}
            </div>
            <div className="text-[10px] text-slate-500">
              {CONQUER_V4_INFO.unitTestsNote}
            </div>
          </div>
        </div>
      </section>

      {/* Ollama Bridge + Golden Set Checklist */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">
            اختبار جسر Ollama المحلي (127.0.0.1:11434)
          </h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            بعد التحقق من البصمة وتسجيل النموذج محلياً، استخدم الأمر التالي
            للتحقق من استجابة النموذج دون أي اتصال خارجي.
          </p>
          <CodeBlock code={ollamaTestSnippet} label="ollama-bridge (bash)" />
        </section>

        <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#232834] pb-2.5">
            <h3 className="text-sm font-semibold text-white">
              قائمة تحقق Golden Set
            </h3>
            <span className="text-xs font-mono text-red-400 tabular-nums">
              {checklist.filter((c) => c.done).length}/{checklist.length}
            </span>
          </div>
          <div className="space-y-2.5">
            {checklist.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => toggleCheck(item.id)}
                className="w-full flex items-start gap-2.5 text-right text-xs text-slate-300 hover:text-white cursor-pointer"
              >
                {item.done ? (
                  <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                )}
                <span className={item.done ? "line-through text-slate-500" : ""}>
                  {item.text}
                </span>
              </button>
            ))}
          </div>
        </section>
      </div>

      {/* Plugins Manifest + conquer/ tree */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
            <Plug className="w-4 h-4 text-red-500" />
            <h3 className="text-sm font-semibold text-white">
              استعراض الإضافات والعقود (Plugins Manifests)
            </h3>
          </div>

          <div className="space-y-3">
            {PLUGIN_MANIFESTS.map((plg) => (
              <div
                key={plg.id}
                className="rounded-lg border border-[#232834] bg-[#050608] p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-semibold text-white" dir="ltr">
                    {plg.name} <span className="text-slate-500">v{plg.version}</span>
                  </span>
                  <span
                    className={`font-mono text-[10px] uppercase ${
                      plg.healthStatus === "active"
                        ? "text-emerald-400"
                        : "text-amber-400"
                    }`}
                  >
                    {plg.healthStatus}
                  </span>
                </div>
                <p className="text-xs text-slate-400">{plg.description}</p>
                <div
                  className="text-[10px] font-mono text-slate-500 space-y-0.5"
                  dir="ltr"
                >
                  <div>PERMS: {plg.permissions.join(" · ")}</div>
                  <div>LIMIT: {plg.resourceLimit}</div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="xl:col-span-5 rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 border-b border-[#232834] pb-3">
            <div className="flex items-center gap-2">
              <FolderTree className="w-4 h-4 text-red-500" />
              <h3 className="text-sm font-semibold text-white">
                هيكل مشروع conquer/
              </h3>
            </div>
            <a
              href="/api/conquer/download-v4?kind=tree"
              download="init-conquer-tree.sh"
              className="inline-flex items-center gap-1 text-[11px] text-red-400 hover:text-red-300"
            >
              <Download className="w-3.5 h-3.5" />
              <span>تصدير سكربت البناء</span>
            </a>
          </div>
          <pre
            dir="ltr"
            className="rounded-lg border border-[#232834] bg-[#050608] p-4 font-mono text-[11px] text-slate-300 leading-relaxed overflow-x-auto max-h-[500px] overflow-y-auto"
          >
            {CONQUER_PROJECT_TREE}
          </pre>
        </section>
      </div>
    </div>
  );
}
