import { Download, MessageSquare, CheckCircle2, ShieldCheck } from "lucide-react";
import { CodeBlock } from "./CodeBlock";
import type { AuthMode, InstallMethod, ShellType } from "../data/kaliSetupData";

interface SetupGuideViewProps {
  shell: ShellType;
  setShell: (shell: ShellType) => void;
  method: InstallMethod;
  setMethod: (method: InstallMethod) => void;
  authMode: AuthMode;
  setAuthMode: (mode: AuthMode) => void;
  commandName: string;
  setCommandName: (name: string) => void;
  onOpenAssistant: (prefill?: string) => void;
}

export function SetupGuideView({
  shell,
  setShell,
  method,
  setMethod,
  authMode,
  setAuthMode,
  commandName,
  setCommandName,
  onOpenAssistant,
}: SetupGuideViewProps) {
  const safeCommand = /^[a-zA-Z0-9_-]{2,20}$/.test(commandName)
    ? commandName
    : "ask";
  const rcFile = shell === "zsh" ? "~/.zshrc" : "~/.bashrc";
  const showCli = method === "both" || method === "cli";
  const showPython = method === "both" || method === "python";
  const needsApiKey = authMode === "api-key" || showPython;

  const downloadUrl = `/api/download-installer?shell=${shell}&method=${method}&authMode=${authMode}&commandName=${encodeURIComponent(
    safeCommand
  )}`;

  const step1Packages = [
    "sudo apt update",
    showCli && showPython
      ? "sudo apt install -y nodejs npm python3 python3-venv curl"
      : showCli
      ? "sudo apt install -y nodejs npm curl"
      : "sudo apt install -y python3 python3-venv python3-pip curl",
  ].join("\n");

  const step2Cli = `sudo npm install -g @google/gemini-cli
gemini --version`;

  const step3Python = `python3 -m venv ~/.gemini-kali-venv
~/.gemini-kali-venv/bin/pip install --upgrade pip google-genai
mkdir -p ~/.local/bin

cat << 'EOF' > ~/.local/bin/${safeCommand}
#!${"$"}HOME/.gemini-kali-venv/bin/python3
import os, sys
from google import genai

api_key = os.environ.get("GEMINI_API_KEY")
if not api_key:
    print("Error: GEMINI_API_KEY not found in environment.", file=sys.stderr)
    sys.exit(1)

piped = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
prompt = " ".join(sys.argv[1:]).strip()
if not prompt and not piped:
    print("Usage: ${safeCommand} 'question' OR cmd | ${safeCommand} 'analyze'")
    sys.exit(0)

full_prompt = f"{prompt}\\n\\n{piped}".strip() if piped else prompt
client = genai.Client(api_key=api_key)
res = client.models.generate_content(
    model="gemini-2.5-flash",
    contents=full_prompt,
    config={"system_instruction": "You are a Kali Linux expert. Reply clearly in Arabic."}
)
print(res.text)
EOF

sed -i "s|#!.*|#!$HOME/.gemini-kali-venv/bin/python3|" ~/.local/bin/${safeCommand}
chmod +x ~/.local/bin/${safeCommand}`;

  const stepOauthCmd = `# شغّل الأداة واختر: 1. Sign in with Google
gemini

# لو احتجت تغيير الحساب لاحقاً اكتب داخل الجلسة:
/auth`;

  const step4Env = needsApiKey
    ? `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ${rcFile}
echo 'export GEMINI_API_KEY="YOUR_GEMINI_API_KEY"' >> ${rcFile}
source ${rcFile}`
    : `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ${rcFile}
source ${rcFile}`;

  const verifyCommands = [
    showCli ? "node -v && command -v gemini" : null,
    needsApiKey
      ? `[ -n "$GEMINI_API_KEY" ] && echo "GEMINI_API_KEY is loaded" || echo "Missing GEMINI_API_KEY"`
      : null,
    showPython ? `command -v ${safeCommand}` : null,
    showPython
      ? `${safeCommand} "تأكد من الاتصال واعطني أمر فحص الشبكة في كالي"`
      : `gemini`,
  ]
    .filter(Boolean)
    .join("\n");

  const pipeExampleCmd = showPython
    ? `# تمرير مخرجات أي أداة لجمناي مباشرة:\nnmap -sV 192.168.1.1 | ${safeCommand} "لخصلي المنافذ المفتوحة والخدمات"
sudo apt update 2>&1 | ${safeCommand} "لو في خطأ قولي حله"`
    : `# تشغيل Gemini CLI داخل مجلد المشروع الحالي:\ncd ~/my-security-lab && gemini`;

  return (
    <div className="space-y-8">
      {/* Hero & Configurator Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/60 p-6 md:p-8 flex flex-col justify-between space-y-6">
          <div className="space-y-3">
            <p className="text-xs font-medium text-sky-400">
              إعداد بيئة كالي لينكس · Zsh / Bash · تسجيل جوجل أو مفتاح مجاني
            </p>
            <h1 className="text-2xl md:text-4xl font-bold text-white leading-tight">
              أضف جمناي مباشرة داخل طرفية كالي لينكس لمساعدتك في الأوامر والتحليل
            </h1>
            <p className="text-slate-300 text-[15px] leading-relaxed max-w-2xl">
              يمكنك تشغيل <span className="font-mono text-sky-300">gemini</span>{" "}
              عبر تسجيل الدخول المباشر بحساب جوجل بدون مفتاح API، أو إعداد
              الباقة المجانية من Google AI Studio لأدوات الطرفية والـ Pipe، ثم
              تأكيد التشغيل بأمر واحد.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <a
              href={downloadUrl}
              download="kali-gemini-setup.sh"
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-4 h-4" />
              <span>تحميل سكريبت التثبيت التلقائي</span>
            </a>

            <button
              type="button"
              onClick={() =>
                onOpenAssistant(
                  "عايز أتأكد إن تثبيت Gemini CLI وتسجيل الدخول بحساب جوجل في كالي شغال تمام، إيه الخطوات لو ظهرلي خطأ في Node.js؟"
                )
              }
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 hover:border-slate-500 bg-slate-800/70 hover:bg-slate-800 text-slate-100 font-medium text-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <MessageSquare className="w-4 h-4 text-sky-400" />
              <span>اسأل المساعد المباشر الآن</span>
            </button>
          </div>
        </div>

        {/* Interactive Environment Configurator */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/60 p-6 space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <h2 className="text-base font-semibold text-white">
              تخصيص التثبيت لنظامك
            </h2>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-slate-400">
                طريقة التفعيل والمصادقة
              </label>
              <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
                <button
                  type="button"
                  onClick={() => setAuthMode("google-oauth")}
                  className={`px-2.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    authMode === "google-oauth"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  حساب جوجل (بدون مفتاح)
                </button>
                <button
                  type="button"
                  onClick={() => setAuthMode("api-key")}
                  className={`px-2.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    authMode === "api-key"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  مفتاح AI Studio المجاني
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-slate-400">
                نوع الطرفية (Shell)
              </label>
              <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
                <button
                  type="button"
                  onClick={() => setShell("zsh")}
                  className={`px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    shell === "zsh"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Zsh (الافتراضي في كالي)
                </button>
                <button
                  type="button"
                  onClick={() => setShell("bash")}
                  className={`px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    shell === "bash"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Bash
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-slate-400">
                طريقة الدمج المطلوبة
              </label>
              <div className="grid grid-cols-3 gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
                <button
                  type="button"
                  onClick={() => setMethod("both")}
                  className={`px-2.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    method === "both"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  الاثنين معاً
                </button>
                <button
                  type="button"
                  onClick={() => setMethod("cli")}
                  className={`px-2.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    method === "cli"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  CLI الرسمي
                </button>
                <button
                  type="button"
                  onClick={() => setMethod("python")}
                  className={`px-2.5 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    method === "python"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  أداة بايثون
                </button>
              </div>
            </div>

            {showPython && (
              <div className="space-y-2">
                <label
                  htmlFor="cmd-name-input"
                  className="block text-xs font-medium text-slate-400"
                >
                  اسم الأمر المختصر في الطرفية
                </label>
                <input
                  id="cmd-name-input"
                  type="text"
                  dir="ltr"
                  value={commandName}
                  onChange={(e) => setCommandName(e.target.value)}
                  placeholder="ask"
                  maxLength={20}
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-500"
                />
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-slate-800 text-xs text-slate-400 flex items-center justify-between">
            <span>ملف الإعدادات المستهدف</span>
            <span className="font-mono text-slate-200" dir="ltr">
              {rcFile}
            </span>
          </div>
        </div>
      </section>

      {/* One-Liner Quick Install if downloaded */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="text-lg font-semibold text-white">
            التشغيل السريع بعد تحميل الملف
          </h2>
          <span className="text-xs text-slate-400">
            نفذ هذا الأمر في مجلد Downloads على كالي
          </span>
        </div>
        <CodeBlock
          label="kali@kali:~/Downloads"
          code={`chmod +x kali-gemini-setup.sh && ./kali-gemini-setup.sh`}
        />
      </section>

      {/* Step-by-Step Editorial Guide */}
      <section className="space-y-6">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2 className="text-xl font-semibold text-white">
            خطوات التثبيت والتفعيل بالتفصيل
          </h2>
          <span className="text-xs text-slate-400">
            تعمل على Kali Linux 2024 / 2025 / 2026
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Step 01 */}
          <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
            <div className="space-y-1.5">
              <h3 className="text-base font-semibold text-white">
                01. تحديث المستودعات وتثبيت المتطلبات الأساسية
              </h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                نبدأ بتحديث حزم كالي وتثبيت Node.js وبيئة بايثون المطلوبة لتشغيل
                الأداة بدون تعارض مع حزم النظام.
              </p>
            </div>
            <CodeBlock label="bash · apt" code={step1Packages} />
          </article>

          {/* Step 02 (CLI) */}
          {showCli && (
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-white">
                  02. تثبيت Gemini CLI الرسمي من Google
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  يمنحك جلسة محادثة تفاعلية كاملة داخل الطرفية مع دعم تسجيل
                  الدخول بحساب جوجل مجاناً بدون الحاجة لمفتاح API.
                </p>
              </div>
              <CodeBlock label="npm global install" code={step2Cli} />
            </article>
          )}

          {/* Authentication Card: Google Account OAuth (No API Key) */}
          {authMode === "google-oauth" && showCli && (
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-white">
                  03. تسجيل الدخول بحساب جوجل في Gemini CLI (بدون مفتاح)
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  عند تشغيل <span className="font-mono text-slate-200">gemini</span>{" "}
                  لأول مرة سيظهر لك خيار المصادقة؛ اختر{" "}
                  <span className="text-slate-200 font-medium">1. Sign in with Google</span>{" "}
                  ليفتح المتصفح وتوافق بحسابك المجاني وتُحفظ الجلسة تلقائياً.
                </p>
              </div>
              <CodeBlock label="google oauth login" code={stepOauthCmd} />
            </article>
          )}

          {/* Google AI Studio Free Tier Walkthrough */}
          {needsApiKey && (
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-white">
                  {authMode === "google-oauth"
                    ? "الحصول على مفتاح مجاني لأداة بايثون (Pipe)"
                    : "03. استخراج مفتاح الباقة المجانية من Google AI Studio"}
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  {authMode === "google-oauth"
                    ? `تشغيل الأمر السريع (${safeCommand}) عبر بايثون يحتاج مفتاحاً مجانياً من Google AI Studio، بينما الأمر التفاعلي gemini يعمل بحساب جوجل مباشرة.`
                    : "اتبع الخطوات التالية في متصفحك على كالي لإنشاء مفتاح مجاني في ثوانٍ بدون بطاقة ائتمان:"}
                </p>
              </div>
              <ol className="space-y-2.5 text-sm text-slate-300 leading-relaxed list-decimal list-inside">
                <li>
                  افتح موقع{" "}
                  <span className="font-mono text-sky-300" dir="ltr">
                    aistudio.google.com/apikey
                  </span>{" "}
                  وسجل الدخول بحساب جوجل.
                </li>
                <li>
                  اضغط على زر{" "}
                  <span className="font-medium text-white">Create API key</span>{" "}
                  واختر مشروعاً جديداً على الباقة المجانية (Free tier).
                </li>
                <li>
                  انسخ المفتاح الناتج واستبدل به عبارة{" "}
                  <span className="font-mono text-slate-200" dir="ltr">
                    YOUR_GEMINI_API_KEY
                  </span>{" "}
                  في خطوة الحفظ بملف{" "}
                  <span className="font-mono text-slate-200" dir="ltr">
                    {rcFile}
                  </span>
                  .
                </li>
              </ol>
            </article>
          )}

          {/* Step Python */}
          {showPython && (
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4 lg:col-span-2">
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-white">
                  إنشاء أداة الطرفية السريعة ({safeCommand}) عبر Python
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  نستخدم بيئة افتراضية{" "}
                  <span className="font-mono text-slate-300">venv</span> لتجنب
                  خطأ{" "}
                  <span className="font-mono text-slate-300">
                    externally-managed-environment
                  </span>{" "}
                  الشهير في كالي لينكس، ثم ننشئ أمراً تنفيذياً يدعم السؤال
                  المباشر أو تمرير مخرجات الأدوات عبر Pipe.
                </p>
              </div>
              <CodeBlock
                label={`~/.local/bin/${safeCommand}`}
                code={step3Python}
              />
            </article>
          )}

          {/* Permanent Shell Persistence */}
          <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
            <div className="space-y-1.5">
              <h3 className="text-base font-semibold text-white">
                حفظ الإعدادات بشكل دائم في {rcFile}
              </h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                {needsApiKey
                  ? `يحفظ المسار ومفتاح GEMINI_API_KEY في ${rcFile} ثم يعيد تحميل التيرمنال فوراً لتعمل الأداة في كل جلسة جديدة.`
                  : `يضيف مجلد الأدوات المحلية إلى PATH داخل ${rcFile} ويعيد تحميل التيرمنال.`}
              </p>
            </div>
            <CodeBlock label={rcFile} code={step4Env} />
          </article>

          {/* Terminal Verification Card */}
          <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
            <div className="space-y-1.5">
              <h3 className="text-base font-semibold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
                <span>التأكد أن التثبيت والمفتاح يعملان في التيرمنال</span>
              </h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                تحقق من نسخة Node.js وتوفر الأوامر وتحميل المتغير البيئي بدون
                طباعة قيمة المفتاح السرية على الشاشة:
              </p>
            </div>
            <CodeBlock label="verify in kali" code={verifyCommands} />
          </article>

          {/* Usage verification */}
          <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4 lg:col-span-2">
            <div className="space-y-1.5">
              <h3 className="text-base font-semibold text-white flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>أمثلة التشغيل والتحليل الفوري من تيرمنال كالي</span>
              </h3>
              <p className="text-sm text-slate-400 leading-relaxed">
                جرب تشغيل المساعد مباشرة أو تمرير مخرجات أدوات كالي ليقوم
                بشرحها واقتراح الخطوة التالية.
              </p>
            </div>
            <CodeBlock label="usage examples" code={pipeExampleCmd} />
          </article>
        </div>
      </section>
    </div>
  );
}
