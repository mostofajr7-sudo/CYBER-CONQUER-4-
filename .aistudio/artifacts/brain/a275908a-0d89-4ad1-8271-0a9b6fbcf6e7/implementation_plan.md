# CYBER CONQUER 4 — MOSTAFA CONTROL (PHASE 2–6 Plan)

خطة معمارية وتنفيذية متكاملة لتحويل **CYBER CONQUER 4** إلى منصة استخبارات أمنية محلية موحدة بهوية **CYBER CONQUER 4 — MOSTAFA CONTROL** (تطوير: **MOSTOFAJR7 — Mostafa Mohamed**)، بالاعتماد على **Model-Agnostic Runtime + Platform Knowledge Base + RAG + Tool Calling** بدلاً من الاعتماد على GGUF/QLoRA كمسار أساسي، مع الحفاظ التام على جميع الوظائف الحالية وملفات القرص.

## User Review & Critical Decisions

> [!IMPORTANT]
> **القرارات المؤكدة من إجاباتك:**
> - **مراجع GGUF / QLoRA القديمة**: تُبقى كخيار ثانوي داخل إعدادات المحلي فقط (دون حذف أي ملف من القرص)، بينما يصبح المسار الأساسي للمنصة مبنياً على **Knowledge Base + RAG + Tool Calling + Model Router**.
> - **الهوية البصرية**: ترقية الهوية في كامل المنصة والشريط العلوي وعنوان المتصفح إلى **CYBER CONQUER 4 — MOSTAFA CONTROL**.
> - **الأولوية**: تنفيذ كل الأفكار ضمن معمارية متدرجة ومترابطة لا تكسر أي ميزة عاملة حالياً.
> - **التخزين**: حفظ محلي دائم بالخادم بصيغة JSON (جاهز للعمل دون إنترنت على Kali Linux) مع الإبقاء على `localStorage` والخزنة المشفّرة **AES-256-GCM** في المتصفح وتوثيق مسار الترقية الاختياري إلى SQLite/PostgreSQL.

> [!WARNING]
> **الصدق المعماري (Zero Hallucinated Status):** أي خدمة تتطلب Docker/Podman فعلياً أو أدوات Kali المثبتة محلياً أو قاعدة بيانات خارجية ستظهر بحالتها الحقيقية (**مُفعّلة محلياً / جاهزة كسكربت / مخطّطة**) ولن تدّعي المنصة أنها تشغّل حاويات Docker حية داخل بيئة معاينة المتصفح إن لم يكن Daemon متاحاً.

---

## 1. Overview & Core Concept

- **ما الذي تبنيه هذه المرحلة؟** طبقة تحكم مركزية (**MOSTAFA CONTROL**) توحّد كل مكونات **CYBER CONQUER 4** تحت سقف واحد:
  1. **نظام معرفة المنصة الدائم (CONQUER Platform Knowledge + RAG)**: فهرس محلي دائم يحتوي على هوية المشروع، المعمارية، جميع الوحدات والأدوات، عقود API، القرارات التطويرية، المشكلات المعروفة، نتائج الاختبارات، وحالة التكامل — يُسترجع عبر محرك RAG فعلي (BM25/Token-Weighted + Source Citations) للإجابة بدقة عن المنصة دون اختراع مكونات غير موجودة.
  2. **ترقية نظام تحديث الثغرات الموجود (بدون تكرار)**: توسيع مزامنة **CISA KEV** القائمة لتشمل **NVD** و**OSV** و**GitHub Security Advisories (GHSA)** مع كاش دائم على القرص، اكتشاف التكرار والتغييرات، سجل تاريخ التحديثات، وربط مباشر بفهرس **RAG** — مع التذكير الدائم بأن وجود CVE لا يعني تأثر الأصل دون التحقق من الإصدار والدليل.
  3. **مركز الحاويات والأدوات (`Container Center` & `Tool Center`)**: سجل منظم للخدمات العشر المنطقية (الشبكة، الويب، API، الكود، الثغرات، التهديدات، سلوك البرمجيات الخبيثة، الجنائيات، السجلات، التقارير) مع تتبع الإصدارات، الاعتماديات، العزل، وأقل صلاحيات ممكنة (**Least-Privilege**)، وربط حقيقي بحالة الخدمات المتاحة + تصدير إعدادات `docker-compose` معزولة لجهاز Kali.
  4. **ترقية الطرفية إلى `JR7 TERMINAL`**: واجهة طرفية موحدة تتكامل مع سجل الأدوات، تشرح الأوامر، تحلّل المخرجات والأخطاء، تعرض حالة التثبيت، تحفظ تاريخ الجلسات والأدلة، وتفرض بوابة النطاق والصلاحيات قبل أي عملية.
  5. **سجل المحركات الأمنية الـ 14 الموحّد + تصور ARTEX الصريح**: ربط المحركات القائمة وإظهار الفجوات الحقيقية للمحركات الإضافية (`IAM`، `Cloud`، `API`، `Configuration Review`)، وتوثيق أدوار ARTEX (`CORE / INTELLIGENCE / GUARD / INSIGHT / CONNECTOR`) مع تأكيد أن `Scope Checker` مستقل دائماً خارج ARTEX والنماذج.
  6. **حزمة اختبارات مؤتمتة حقيقية (PHASE 6)**: اختبارات آلية قابلة للتشغيل (`npm test`) تغطي بوابة النطاق، تتبّع الأدلة وبصمات SHA-256، قفل فرضيات الذكاء الاصطناعي، إزالة التكرار، استرجاع RAG، وتوليد التقرير ثنائي اللغة مع الحماية من XSS.

---

## 2. User Experience & Visual Design

- **الهوية**: `CYBER CONQUER 4 — MOSTAFA CONTROL` — **Black Cyber Theme** (`#05080f` / `#070b11` / `#0d131d`) + **Red Intelligence Core** (`#dc2626`) + **Neon Blue/Cyan Accents** (`#06b6d4`) مع لمسات زجاجية هادئة وحدود رفيعة (`1px #1f2b3c`).
- **الخطوط**: `Orbitron` للعناوين السيبرانية، `Tajawal` للواجهة العربية، و`JetBrains Mono` (`tabular-nums`) للأرقام، التوقيتات، البصمات، وسجلات الطرفية.
- **التنظيم العملي للشريط الجانبي (دون كسر أي تبويب قائم)**:
  - `لوحة القيادة الرئيسية` (الواجهة مع الشعار المرفق وخريطة الغرف)
  - `MOSTAFA CONTROL` (**جديد**: لوحة التحكم المركزية لجميع المكوّنات الـ 11 والخدمات والسياسات)
  - `المهمة التلقائية` (دورة العمل بـ 6 محركات و**CONQUER MASTER REPORT**)
  - `مركز العقول والذكاء` (Multi-Model Gateway + AI Council + RAG Context)
  - `مركز المعرفة وRAG` (**مُرقّى**: Platform Knowledge Base + اختبارات الاسترجاع + تحديثات الثغرات المربوطة)
  - `مركز الحاويات والأدوات` (**جديد**: Container Center + Tool Registry + Lifecycle & Isolation)
  - `جناح Pentest المضبوط` (محولات Metasploit / Hydra / SQLmap / FFUF المستقلة)
  - `الشبكة والنطاق` (Nmap + YAML Scope + Drift)
  - `الكود والثغرات` (**مُرقّى**: Auto-Updater متعدد المصادر KEV/NVD/OSV/GHSA)
  - `المعرفة والتقارير` (التقارير الموحدة، الخزنة المشفرة، التدقيق)
  - `البيئة المحلية` (GGUF/QLoRA كخيار ثانوي مؤرشف فقط + إعداد Kali + حزمة ARTEX)
  - زر **JR7 TERMINAL** الدائم في الشريط العلوي والجانبي (`Ctrl + `‎).
- **انضباط الواجهة**: أيقونات `ToolIcon` مخصصة، حالات موثقة بنصوص هادئة مع فواصل `·` دون حشود وسوم دائرية (zero-pill clutter)، وتصميم متجاوب للحاسوب والموبايل.

---

## 3. Architecture Diagram, Security & Container Boundaries (PHASE 2)

```
┌────────────────────────────────────────────────────────────────────────────┐
│            Browser Interface — CYBER CONQUER 4 — MOSTAFA CONTROL           │
│  Dashboard · AI Chat · MOSTAFA CONTROL · JR7 TERMINAL · Knowledge · Vault  │
└─────────────────────────────────────┬──────────────────────────────────────┘
                                      │ HTTP/JSON & SSE (Localhost-first)
                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                    Local Backend / API Gateway (Express)                   │
│  • Auth/Role Policy Context     • Rate & Payload Guard    • Health API     │
│  • SSRF-Safe External Check     • Secret Redaction        • Audit Trail    │
└───────────────────────────────┬───────────────────┬────────────────────────┘
                                │                   │
          ┌─────────────────────▼─────┐     ┌───────▼────────────────────────┐
          │      MOSTAFA CONTROL      │     │    Independent Scope & Guard   │
          │  • AI Orchestrator        │◄────┤  • YAML Fail-Closed Checker    │
          │  • Task Dispatcher        │     │  • Authorization & Allowlist   │
          │  • Tool & Container Reg.  │     │  • Time Window & E-Stop        │
          │  • Session & Policy Mgr.  │     │  (Always OUTSIDE AI & ARTEX)   │
          └───────┬─────────────┬─────┘     └────────────────────────────────┘
                  │             │
   ┌──────────────▼────┐   ┌────▼────────────────────────────────────────────┐
   │  Platform RAG KB  │   │     Container & Tool Ecosystem (Kali Linux)     │
   │  • Persistent     │   │  [Isolated Non-Root Least-Privilege Groups]     │
   │    Local JSON     │   │   Net · Web · API · Code · Vuln · Threat ·      │
   │  • Project Docs,  │   │   Malware · Forensics · Logs · Reporting        │
   │    APIs & Schema  │   │  • ARTEX Bridge (CORE/INT/GUARD/INSIGHT/CONN)   │
   │  • KEV/NVD/OSV/   │   └────────────────────────┬────────────────────────┘
   │    GHSA Sync Diff │                            │
   └──────────────┬────┘                            ▼
                  │         ┌────────────────────────────────────────────────┐
                  └────────►│   Evidence → Correlation → Validation → Report │
                            │   SHA-256 · Observation/Potential/Validated/   │
                            │   Confirmed · AR/EN · HTML · JSON · PDF Print  │
                            └────────────────────────────────────────────────┘
```

### عقود الـ API الجديدة والمُحدّثة
- **حالة التحكم المركزي**: `GET /api/conquer/control/overview` — يعرض حالة جميع مكوّنات **MOSTAFA CONTROL**، حالة الـ 14 محركاً، إحصاءات الجلسات، والمخاطر والسياسات الفعالة.
- **نظام المعرفة وRAG**:
  - `GET /api/conquer/knowledge/index` — يعرض فهرس الوثائق والوحدات وإصدار الفهرس وتاريخ آخر تحديث.
  - `POST /api/conquer/knowledge/reindex` — يعيد بناء فهرس المعرفة المحلي من الحقائق الفعلية للمنصة ويسجل التغيير في التخزين الدائم.
  - `POST /api/conquer/knowledge/search` — يسترجع أكثر المقاطع صلة مع **معرّف المصدر وتاريخ التحديث ودرجة التطابق** لاستخدامها داخل الدردشة والتحليل (دون اختراع مكونات غير موجودة).
- **ترقية Vulnerability Auto-Updater**:
  - توسيع `GET /api/conquer/vulns/kev` بإضافة `GET /api/conquer/vulns/sources` و`POST /api/conquer/vulns/sync` لمزامنة **CISA KEV + OSV + NVD (اختياري بدون مفتاح بحد معدل آمن) + GHSA** مع كاش دائم على القرص واكتشاف الفروقات (`added / updated / unchanged`) وحقن الملخصات تلقائياً في فهرس **RAG**.
- **مركز الحاويات والأدوات**:
  - `GET /api/conquer/containers` — يعرض سجل الخدمات الـ 10 المنطقية، حدود الشبكة والعزل، حالة التوافر الحقيقية (متصل/غير متصل/سكربت)، وإعدادات `least-privilege`.
  - `GET /api/conquer/containers/compose` — يولّد وينزّل ملف `docker-compose.conquer4.yml` معزول (`no-new-privileges`, `read_only`, شبكة داخلية، بدون صلاحيات Root).
- **تحليل وشرح JR7 TERMINAL**:
  - `POST /api/conquer/terminal/explain` — يشرح الأوامر، يحلل المخرجات، ويشخّص الأخطاء مع فحص مسبق بالـ `Scope Checker`.

### حدود العزل والأمان (Security & Container Boundaries)
- **لا صلاحيات Root عامة** للنموذج أو ARTEX أو أدوات التحليل.
- **Containers ليست وحدها ضماناً كاملاً**: تُدعم بعزل الشبكة، `read_only` حيث أمكن، حدود موارد (`memory`/`cpus`)، بوابة موافقة بشرية، وحجب تلقائي للأسرار.
- **مراجعة الاختلافات قبل الادّعاء**: وجود `CVE` في الفهرس أو `NVD`/`OSV` لا يُحوّل إلى ثغرة مؤكدة إلا بعد مطابقة الإصدار والسياق والدليل البشري.

---

## 4. Key Product Decisions & Trade-Offs

- **تخزين محلي دائم بالخادم بصيغة JSON (`local-store`)**:
  - *لماذا*: يعمل فوراً دون تبعيات تثبيت ثقيلة في بيئة المعاينة وعلى Kali Linux، ويوفر حفظاً حقيقياً لمعرفة المنصة وسجل تغييرات الثغرات خارج `localStorage`، مع إبقاء الخزنة المشفّرة **AES-256-GCM** للمستخدم.
  - *البديل*: PostgreSQL أو SQLite — مؤجل كترقية اختيارية موثّقة حتى لا ينكسر التشغيل المحلي السريع.
- **محرك RAG محلي حتمي (Weighted Token / BM25 + Citations)**:
  - *لماذا*: شفاف، سريع، خالٍ من الهلوسة في الاسترجاع، يعمل دون إنترنت، ويعطي مصدر وتاريخ كل معلومة، كما يسهل اختباره آلياً بـ **Golden Evaluation Set**.
- **توحيد سجل القدرات بصراحة تامة (`IMPLEMENTED` / `PARTIAL` / `TESTED` / `PLANNED`)**:
  - *لماذا*: يمنع التضارب بين القوائم الأربع السابقة، ويفصل بوضوح بين الموجود والمختبر والمخطّط.
- **الإبقاء على GGUF / QLoRA في إعدادات المحلي كخيار ثانوي**:
  - *لماذا*: يلتزم بقرارك بعدم حذف أي ملفات أو خيارات تاريخية مع نقل الثقل الهندسي الكامل إلى **RAG + Multi-Model Router + Tool Calling**.

---

## 5. Phased Execution Checklist (PHASE 2 → PHASE 6)

1. **التخزين الدائم وRAG وPlatform Knowledge**: إنشاء طبقة التخزين المحلي بالخادم + فهرس **CONQUER Platform Knowledge** الفعلي (الهوية، الوحدات، APIs، المعمارية، قرارات التطوير، الفجوات المعروفة، نتائج الاختبارات) + محرك استرجاع **RAG** بمصادر موثقة.
2. **ترقية Vulnerability Auto-Updater (دون تكرار)**: إضافة مزامنة **CISA KEV + OSV + NVD/GHSA** مع كاش دائم على القرص، سجل تغييرات/فروقات، إزالة التكرار، وحقن التحديثات في **RAG**.
3. **مركز `MOSTAFA CONTROL` و`Container Center` و14 Engine Registry**: إنشاء مسارات الخادم ولوحات الواجهة لإدارة المكونات الـ 11، سجل الحاويات العشر المعزولة مع توليد `docker-compose.conquer4.yml` بأقل صلاحيات، وتكامل `JR7 TERMINAL` مع سجل الأدوات وشرح الأوامر وتشخيص الأخطاء.
4. **ترقية الهوية والبصريات (`CYBER CONQUER 4 — MOSTAFA CONTROL`)**: تحديث العنوان والشعار والشريط الجانبي وربط **GGUF/QLoRA** كخيار ثانوي داخل المحلي فقط، وربط **RAG** بالمحادثة الحية للإجابة بدقة عن بنية المشروع.
5. **الاختبارات والتحقق الحقيقي (PHASE 6)**: إنشاء وتشغيل حزمة اختبارات مؤتمتة فعلية (`npm test`) للتحقق من:
   - بوابة النطاق المستقلة (`Fail-Closed` ورفض الأهداف خارج النطاق).
   - تتبّع الأدلة وبصمات **SHA-256** وقفل فرضيات الذكاء الاصطناعي.
   - دقة استرجاع **RAG** لأسئلة بنية المشروع (عربي/إنجليزي).
   - صحة توليد التقارير والتهريب الآمن لـ **HTML/XSS**.
   - ثم تشغيل `tsc --noEmit` و`vite build` وإعادة تشغيل الخادم وتوثيق نتائج الاختبارات الفعلية بكل شفافية.
