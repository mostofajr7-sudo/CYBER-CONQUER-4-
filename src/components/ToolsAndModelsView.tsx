import { Route, Wrench } from "lucide-react";
import { MODEL_ROUTES, TOOL_REGISTRY } from "../data/capabilityCatalog";

export function ToolsAndModelsView() {
  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
          <Wrench className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              سجل الأدوات المصرح بها (Tool Registry)
            </h2>
            <p className="text-[11px] text-slate-400">
              قائمة الأدوات والبادئات المعتمدة في سياسة الأمان ووضع المخاطر لكل أداة.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-right border-collapse">
            <thead>
              <tr className="border-b border-[#232834] text-slate-400">
                <th className="py-2.5 px-3">الأداة</th>
                <th className="py-2.5 px-3">البادئة المسموحة</th>
                <th className="py-2.5 px-3">الوضع</th>
                <th className="py-2.5 px-3">الموافقة</th>
                <th className="py-2.5 px-3">الوصف</th>
              </tr>
            </thead>
            <tbody>
              {TOOL_REGISTRY.map((t) => (
                <tr
                  key={t.id}
                  className="border-b border-[#232834]/60 hover:bg-white/[0.02]"
                >
                  <td className="py-3 px-3 font-semibold text-white">
                    {t.name}
                    <div className="text-[10px] text-slate-500">{t.category}</div>
                  </td>
                  <td className="py-3 px-3 font-mono text-red-300" dir="ltr">
                    {t.allowedPrefix}
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-slate-300" dir="ltr">
                    {t.riskMode}
                  </td>
                  <td
                    className={`py-3 px-3 whitespace-nowrap ${
                      t.requiresApproval ? "text-amber-400" : "text-emerald-400"
                    }`}
                  >
                    {t.requiresApproval ? "مطلوبة" : "قراءة فقط"}
                  </td>
                  <td className="py-3 px-3 text-slate-400">{t.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-xl border border-[#232834] bg-[#0C0E13] p-5 space-y-4">
        <div className="flex items-center gap-2 border-b border-[#232834] pb-3">
          <Route className="w-4 h-4 text-red-500" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              موجه النماذج الذكي (Model Router)
            </h2>
            <p className="text-[11px] text-slate-400">
              توجيه المهام حسب مستوى الاستدلال في المعاينة الحية مع بديل Ollama المحلي.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-right border-collapse">
            <thead>
              <tr className="border-b border-[#232834] text-slate-400">
                <th className="py-2.5 px-3">نوع المهمة</th>
                <th className="py-2.5 px-3">النموذج الأساسي</th>
                <th className="py-2.5 px-3">مستوى التفكير</th>
                <th className="py-2.5 px-3">البديل المحلي</th>
                <th className="py-2.5 px-3">المبرر</th>
              </tr>
            </thead>
            <tbody>
              {MODEL_ROUTES.map((r) => (
                <tr
                  key={r.taskType}
                  className="border-b border-[#232834]/60 hover:bg-white/[0.02]"
                >
                  <td className="py-3 px-3 font-medium text-white">
                    {r.taskType}
                  </td>
                  <td className="py-3 px-3 font-mono text-red-300" dir="ltr">
                    {r.primaryModel}
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-300 uppercase" dir="ltr">
                    {r.thinkingLevel}
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-300" dir="ltr">
                    {r.localFallback}
                  </td>
                  <td className="py-3 px-3 text-slate-400">{r.rationale}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
