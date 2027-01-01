# CYBER CONQUER 4 — MOSTAFA CONTROL

**Founder:** `MOSTOFAJR7 — Mostafa Mohamed`  
**Repository:** `https://github.com/mostofajr7-sudo/CYBER-CONQUER-4-.git`

منصة قيادة وتحليل أمني دفاعي متكاملة مبنية بـ **React + Vite + Express + TypeScript + `@google/genai` + Three.js** لإدارة التقييمات الأمنية المصرّح بها، استيراد وتنقية تقارير الأدوات الأمنية، التحقق من النطاق (Fail-Closed Scope)، وشرح الثغرات وتوليد تقارير Bug Bounty الاحترافية.

> **تنبيه الشفافية والسلامة:** المنصة مصممة للعمل الدفاعي والتحليل السلبي (Passive/Read-Only) للتقييمات المصرّح بها كتابياً فقط. لا تنفذ المنصة أي استغلال نشط أو هجمات ضد الأهداف. عند تشغيلها في السحابة بدون مفاتيح API صالحة أو بدون بيئة Kali محلية، تتحول وظائف الذكاء الاصطناعي تلقائياً إلى الوضع المحلي الاحتياطي الموثق (Deterministic Fallback) مع عرض حالة التنفيذ الفعلية بشفافية كاملة.

---

## أبرز المميزات

- **MOSTAFA CONTROL Hub & 14 Engines:** مركز قيادة موحد يجمع واجهة كالي الداكنة، النواة العصبية 3D، ومصفوفة القدرات الموثقة.
- **استوديو الذكاء وتقارير Bug Bounty (`studio`):**
  - **الخط الزمني للأصول (Asset Intelligence Timeline):** يربط تلقائياً الأصول، نوايا الاستكشاف، أدلة HTTP/HAR، نتائج الفحص، مراجعات الكود، ومضيفات Nmap بترتيب زمني.
  - **شارح الثغرات وخطة الإصلاح بالذكاء الاصطناعي:** يستند إلى قاعدة CWE محلية مع ترقية فورية لنموذج Gemini عند توفر مفتاح API صالح (`/api/conquer/findings/explain`).
  - **مقارنة اللقطات الزمنية (Time-Series Snapshot Diff):** حساب درجة الخطورة والتغيّر (`riskDelta`) بين الفحص الأساسي وإعادة الفحص.
  - **قوالب تقارير جاهزة:** تصدير بصيغ `HackerOne` و`Bugcrowd` و`Intigriti` و`HTML` محمي من XSS.
  - **حزمة التصدير الذاتي:** تنزيل ملفات التهيئة المحلية (`bootstrap_kali.sh`، `docker-compose.yml`، `conquer4-postgres.sql`، `policy.json`، `conquer4-go-bridge-contract.json`).
- **طرفية الوكلاء الثلاثة ومجلد المراقبة (`ops_console`):** قراءة آمنة (Read-Only) للتقارير من مجلد `.conquer-inbox/`، تحليل متعدد الملفات، استخراج خدمات Nmap XML/TXT، ومقارنة الفحوصات.
- **مكابح الاستقلالية ومستورد HAR (`brakes`):** حدود الدورات والميزانية ومعدل الطلبات (RPM)، فحص قوائم الأوامر المسموحة (Argv Allowlist مع حظر shell chaining)، تأطير مقاومة حقن الأوامر (`<untrusted_tool_output>`)، واستيراد HAR/HTTP مع تنقية الأسرار والكوكيز تلقائياً.
- **جناح Pentest السلبي ومراقب الحقيقة التنفيذية:** محوّلات سلبية لـ Nuclei، Nmap، FFUF، SQLmap، Hydra، وMetasploit مع إزالة التكرار ببصمة SHA-256 وشاشة مراقبة مباشرة توضّح ما يعمل فعلياً (`LIVE HTTP PASSIVE` / `LOCAL IMPORTED DATA` / `KALI CLI EXECUTED (0)`).

---

## المتطلبات الأساسية

- **Node.js** إصدار `20` أو أحدث (ومعه `npm`)
- **Git**
- *(اختياري للتشغيل المتقدم)*:
  - مفتاح **Gemini API** (أو Anthropic / OpenAI / نقطة LLM مخصصة) داخل ملف `.env`
  - **Ollama** محلياً على `http://127.0.0.1:11434` (مثل النموذج `conquer4-v4`)
  - **ARTEX** محلياً على `http://127.0.0.1:8787` عند استخدامه على جهاز Kali

---

## التثبيت والتشغيل المحلي

### 1. استنساخ المستودع
```bash
git clone https://github.com/mostofajr7-sudo/CYBER-CONQUER-4-.git
cd CYBER-CONQUER-4-
```

### 2. تثبيت الاعتماديات
```bash
npm install
```

### 3. إعداد متغيرات البيئة
انسخ ملف النموذج إلى `.env` واحمِ صلاحياته (لا ترفع ملف `.env` أبداً إلى GitHub):
```bash
cp .env.example .env
chmod 600 .env
```

افتح ملف `.env` وأضف المفاتيح التي تحتاجها (جميع المفاتيح تُقرأ على الخادم فقط ولا تظهر في المتصفح):

| المتغير | الغرض |
| --- | --- |
| `GEMINI_API_KEY` | تفعيل Gemini لتحليل التقارير وشرح الثغرات والمحادثة الحية |
| `APP_URL` | عنوان التطبيق (اختياري محلياً) |
| `ANTHROPIC_API_KEY` | *(اختياري)* تفعيل Claude عبر بوابة تعدد النماذج |
| `OPENAI_API_KEY` | *(اختياري)* تفعيل OpenAI عبر بوابة تعدد النماذج |
| `CUSTOM_LLM_ENDPOINT` / `CUSTOM_LLM_API_KEY` / `CUSTOM_LLM_MODEL` | *(اختياري)* ربط مزوّد LLM متوافق مع OpenAI |
| `OLLAMA_BASE_URL` | عنوان Ollama المحلي (الافتراضي: `http://127.0.0.1:11434`) |
| `OLLAMA_MODEL` | اسم النموذج المحلي (الافتراضي: `conquer4-v4`) |
| `ARTEX_LOCAL_ENABLED` | فحص اتصال ARTEX المحلي على منفذ loopback (`true`/`false`) |

### 4. تشغيل بيئة التطوير
```bash
npm run dev
```
افتح المتصفح على: `http://localhost:3000`

### 5. البناء للإنتاج والتشغيل
```bash
npm run build
npm start
```

---

## الاختبارات والتحقق من الجودة

```bash
# تشغيل حزمة الاختبارات الآلية (21/21 اختباراً)
npm test

# فحص الأنواع (TypeScript)
npm run lint

# بناء المشروع للتأكد من عدم وجود أخطاء
npm run build
```

---

## مجلد المراقبة المحلي (`.conquer-inbox`)

يمكنك وضع ملفات تقارير الأدوات الأمنية (مثل مخرجات `nmap` XML/TXT أو `nuclei` JSONL أو `ffuf` JSON) داخل مجلد `.conquer-inbox/` في جذر المشروع، ثم فتح تبويب **الوكلاء وطرفية الفحص** لقراءتها وتنقيح الأسرار وتحليلها محلياً دون تنفيذ أي أوامر هجومية.

---

## التشغيل على Kali Linux (اختياري)

من داخل المنصة افتح تبويب **استوديو التقارير ← حزمة التصدير الذاتي** أو **تهيئة Kali والنطاق** لتحميل:
- `bootstrap_kali.sh`: سكربت تحقق وقراءة فقط يفحص بيئة Kali و`Ollama` و`ARTEX (8787)` ويضبط صلاحيات `.env`.
- `docker-compose.yml`: تشغيل الحاويات الدفاعية بمبدأ أقل الصلاحيات (Least-Privilege).
- `conquer4-postgres.sql`: مخطط قاعدة بيانات PostgreSQL جاهز للاستضافة الذاتية مع قيد فرادة SHA-256.

---

## رفع المشروع عبر Git يدوياً (اختياري)

```bash
git init
git add .
git commit -m "feat: CYBER CONQUER 4 — MOSTAFA CONTROL initial release"
git branch -M main
git remote add origin https://github.com/mostofajr7-sudo/CYBER-CONQUER-4-.git
git push -u origin main
```

---

## إخلاء المسؤولية والاستخدام المصرح به

استخدم هذه المنصة فقط على الأنظمة والمواقع التي تمتلكها أو لديك **تصريح كتابي مسبق** بتقييمها. جميع المخرجات والتقارير تتطلب مراجعة بشرية قبل الاعتماد أو الإرسال الخارجي.
#   C Y B E R - C O N Q U E R - 4 -  
 #   C Y B E R - C O N Q U E R - 4 -  
 #   C Y B E R - C O N Q U E R - 4 -  
 