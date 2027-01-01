import { useEffect, useRef, useState } from "react";
import { AlertCircle, Send, Trash2, Sparkles } from "lucide-react";
import { QUICK_ASSISTANT_PROMPTS } from "../data/kaliSetupData";
import { CodeBlock } from "./CodeBlock";

export type AssistantMode = "general" | "analyze" | "script";

export interface ChatMessage {
  id: string;
  role: "user" | "model";
  text: string;
}

interface LiveAssistantViewProps {
  pendingPrompt: string | null;
  onConsumePendingPrompt: () => void;
}

function renderMessageContent(text: string) {
  const parts = text.split(/(```[\s\S]*?```)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("```") && part.endsWith("```")) {
      const lines = part.slice(3, -3).split("\n");
      const firstLine = lines[0]?.trim() ?? "";
      const hasLang = /^[a-zA-Z0-9_-]+$/.test(firstLine);
      const lang = hasLang ? firstLine : "bash";
      const code = (hasLang ? lines.slice(1) : lines).join("\n").trim();
      return (
        <div key={idx} className="my-3">
          <CodeBlock code={code} label={lang} compact />
        </div>
      );
    }
    return (
      <div
        key={idx}
        className="whitespace-pre-wrap text-[15px] leading-relaxed text-slate-200"
      >
        {part}
      </div>
    );
  });
}

export function LiveAssistantView({
  pendingPrompt,
  onConsumePendingPrompt,
}: LiveAssistantViewProps) {
  const [mode, setMode] = useState<AssistantMode>("general");
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [isStreaming, setIsStreaming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isStreaming]);

  const sendMessage = async (
    textToSend: string,
    overrideMode?: AssistantMode
  ) => {
    const trimmed = textToSend.trim();
    if (!trimmed || isStreaming) return;

    const activeMode = overrideMode ?? mode;
    if (overrideMode) setMode(overrideMode);

    setError(null);
    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      text: trimmed,
    };
    const modelMsgId = `m-${Date.now() + 1}`;
    const nextHistory = [...messages, userMsg];

    setMessages([...nextHistory, { id: modelMsgId, role: "model", text: "" }]);
    setInput("");
    setIsStreaming(true);

    try {
      const response = await fetch("/api/assistant/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: activeMode,
          messages: nextHistory.map((m) => ({ role: m.role, text: m.text })),
        }),
      });

      if (!response.ok) {
        let errText = "تعذر الاتصال بالمساعد.";
        try {
          const errJson = await response.json();
          if (errJson?.error) errText = errJson.error;
        } catch {
          // keep fallback
        }
        throw new Error(errText);
      }

      const reader = response.body?.getReader();
      if (!reader) throw new Error("لم يتم استلام بث البيانات من الخادم.");

      const decoder = new TextDecoder();
      let buffer = "";
      let accumulated = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split("\n\n");
        buffer = events.pop() ?? "";

        for (const evt of events) {
          const line = evt.trim();
          if (!line.startsWith("data:")) continue;
          const payloadStr = line.slice(5).trim();
          if (!payloadStr) continue;

          const parsed = JSON.parse(payloadStr) as {
            text?: string;
            done?: boolean;
            error?: string;
          };

          if (parsed.error) {
            throw new Error(parsed.error);
          }

          if (parsed.text) {
            accumulated += parsed.text;
            setMessages((prev) =>
              prev.map((m) =>
                m.id === modelMsgId ? { ...m, text: accumulated } : m
              )
            );
          }
        }
      }
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : "حدث خطأ غير متوقع أثناء الرد.";
      setError(msg);
      setMessages((prev) =>
        prev.filter((m) => !(m.id === modelMsgId && m.text === ""))
      );
    } finally {
      setIsStreaming(false);
    }
  };

  useEffect(() => {
    if (pendingPrompt) {
      const prompt = pendingPrompt;
      onConsumePendingPrompt();
      void sendMessage(prompt);
    }
  }, [pendingPrompt]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Sidebar Controls & Quick Prompts */}
      <aside className="lg:col-span-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-5">
        <div className="space-y-2">
          <h2 className="text-base font-semibold text-white">وضع المساعدة</h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            اختر التخصص المناسب لطبيعة سؤالك في كالي لينكس.
          </p>
          <div className="grid grid-cols-1 gap-1.5 pt-1">
            <button
              type="button"
              onClick={() => setMode("general")}
              className={`text-right px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors border cursor-pointer ${
                mode === "general"
                  ? "bg-slate-800 border-sky-500/60 text-white"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
              }`}
            >
              مساعد كالي الشامل والتثبيت
            </button>
            <button
              type="button"
              onClick={() => setMode("analyze")}
              className={`text-right px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors border cursor-pointer ${
                mode === "analyze"
                  ? "bg-slate-800 border-sky-500/60 text-white"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
              }`}
            >
              تحليل مخرجات الطرفية والأخطاء
            </button>
            <button
              type="button"
              onClick={() => setMode("script")}
              className={`text-right px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors border cursor-pointer ${
                mode === "script"
                  ? "bg-slate-800 border-sky-500/60 text-white"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
              }`}
            >
              توليد سكربتات Bash و Python
            </button>
          </div>
        </div>

        <div className="space-y-2.5 pt-4 border-t border-slate-800">
          <h3 className="text-xs font-medium text-slate-400">أمثلة سريعة</h3>
          <div className="space-y-2">
            {QUICK_ASSISTANT_PROMPTS.map((item) => (
              <button
                key={item.label}
                type="button"
                disabled={isStreaming}
                onClick={() => void sendMessage(item.prompt, item.mode)}
                className="w-full text-right px-3.5 py-2.5 rounded-lg border border-slate-800 bg-slate-950/70 hover:bg-slate-800/80 hover:border-slate-700 text-xs text-slate-200 transition-colors cursor-pointer disabled:opacity-50"
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </aside>

      {/* Chat Viewport */}
      <section className="lg:col-span-8 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col min-h-[580px] max-h-[760px]">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-white">
              جلسة مساعد كالي المباشرة
            </h2>
          </div>

          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setMessages([]);
                setError(null);
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>مسح المحادثة</span>
            </button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-16 px-4 space-y-3">
              <h3 className="text-lg font-semibold text-white">
                اسأل عن أي أمر في Kali Linux أو الصق مخرجات الطرفية
              </h3>
              <p className="text-sm text-slate-400 max-w-md leading-relaxed">
                يمكنك تجربة المساعد هنا مباشرة قبل تثبيته على جهازك — اكتب سؤالك
                بالعربية أو الصق رسالة خطأ من الطرفية ليتم تحليلها فوراً.
              </p>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-lg p-4 ${
                  msg.role === "user"
                    ? "bg-slate-800/80 border border-slate-700/70 mr-6 sm:mr-14"
                    : "bg-slate-950/80 border border-slate-800/90 ml-0 sm:ml-6"
                }`}
              >
                <div className="text-xs font-medium text-slate-400 mb-2">
                  {msg.role === "user" ? "أنت" : "مساعد Gemini لكالي"}
                </div>
                {msg.text ? (
                  renderMessageContent(msg.text)
                ) : (
                  <div className="text-sm text-slate-400">جاري التحليل...</div>
                )}
              </div>
            ))
          )}
          <div ref={endRef} />
        </div>

        {error && (
          <div className="mx-5 mb-3 px-4 py-3 rounded-lg border border-red-500/40 bg-red-950/40 text-red-200 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form
          onSubmit={handleSubmit}
          className="p-4 border-t border-slate-800 bg-slate-900/70 rounded-b-xl"
        >
          <div className="flex flex-col sm:flex-row gap-3">
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void sendMessage(input);
                }
              }}
              rows={2}
              placeholder={
                mode === "analyze"
                  ? "الصق مخرجات الطرفية أو رسالة الخطأ هنا..."
                  : "اكتب سؤالك عن كالي لينكس أو اطلب أمراً..."
              }
              className="flex-1 px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 placeholder:text-slate-500 text-sm focus:outline-none focus:border-sky-500 resize-none"
            />
            <button
              type="submit"
              disabled={isStreaming || !input.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="w-4 h-4" />
              <span>{isStreaming ? "جاري الرد..." : "إرسال"}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
