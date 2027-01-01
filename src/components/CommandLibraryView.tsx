import { useMemo, useState } from "react";
import { MessageSquare, Search } from "lucide-react";
import { KALI_COMMANDS, type KaliCommandItem } from "../data/kaliSetupData";
import { CodeBlock } from "./CodeBlock";

interface CommandLibraryViewProps {
  commandName: string;
  onAskGeminiAboutCommand: (prompt: string) => void;
}

type FilterCategory = "all" | KaliCommandItem["category"];

export function CommandLibraryView({
  commandName,
  onAskGeminiAboutCommand,
}: CommandLibraryViewProps) {
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState<FilterCategory>("all");

  const safeCommand = /^[a-zA-Z0-9_-]{2,20}$/.test(commandName)
    ? commandName
    : "ask";

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return KALI_COMMANDS.filter((item) => {
      const matchesCat = category === "all" || item.category === category;
      if (!matchesCat) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.command.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q)
      );
    });
  }, [search, category]);

  return (
    <div className="space-y-6">
      {/* Search & Filter Toolbar */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-4">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="ابحث عن أمر أو أداة (مثل: nmap, apt, tcpdump)..."
            className="w-full pr-10 pl-4 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800">
          {(
            [
              { id: "all", label: "الكل" },
              { id: "recon", label: "الاستطلاع" },
              { id: "system", label: "النظام" },
              { id: "network", label: "الشبكة" },
              { id: "automation", label: "الأتمتة" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setCategory(tab.id)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                category === tab.id
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Results Grid */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-12 text-center space-y-3">
          <p className="text-base font-medium text-white">
            لا توجد أوامر مطابقة لبحثك
          </p>
          <p className="text-sm text-slate-400">
            جرب كلمة مفتاحية أخرى أو امسح الفلتر لعرض كافة الأوامر.
          </p>
          <button
            type="button"
            onClick={() => {
              setSearch("");
              setCategory("all");
            }}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
          >
            إعادة ضبط البحث
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {filtered.map((item) => {
            const customizedPipe = item.geminiPipeExample.replace(
              /\bask\b/g,
              safeCommand
            );
            return (
              <article
                key={item.id}
                className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4 flex flex-col justify-between"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-xs text-slate-400">
                      {item.categoryLabel}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        onAskGeminiAboutCommand(
                          `اشرحلي الأمر التالي في Kali Linux بالتفصيل مع توضيح كل Flag وبدائله الآمنة:\n\n\`${item.command}\``
                        )
                      }
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <MessageSquare className="w-3.5 h-3.5" />
                      <span>اشرح بالمساعد</span>
                    </button>
                  </div>

                  <h3 className="text-base font-semibold text-white">
                    {item.title}
                  </h3>

                  <p className="text-sm text-slate-400 leading-relaxed">
                    {item.description}
                  </p>
                </div>

                <div className="space-y-3 pt-2">
                  <CodeBlock code={item.command} compact />
                  <div className="space-y-1.5">
                    <p className="text-xs text-slate-400">
                      تمرير المخرجات مباشرة لجمناي في الطرفية:
                    </p>
                    <CodeBlock code={customizedPipe} compact />
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
