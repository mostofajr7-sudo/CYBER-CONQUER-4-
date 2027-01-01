import { MASTER_CAPABILITY_CATALOG_134 } from "./masterCatalog134";
import type { CatalogCapabilityItem } from "../types/expansion";

const NEW_ITEMS_135_TO_143: CatalogCapabilityItem[] = [
  {
    num: 135,
    name: "Metasploit Framework Integration",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "Adapter مستقل لتحليل تقارير التقييم المصرح به وتجريد أي حمولات تلقائياً (دون تنفيذ هجمات).",
  },
  {
    num: 136,
    name: "Hydra Integration",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "Adapter مستقل لتحليل تقارير تدقيق سياسات المصادقة مع إخفاء كلمات المرور فور الاستيراد.",
  },
  {
    num: 137,
    name: "SQLmap Integration",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "Adapter مستقل لتحليل تقارير SQL Injection وربط CWE-89 وخطة الإصلاح بالاستعلامات المعلّمة.",
  },
  {
    num: 138,
    name: "FFUF Integration",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "Adapter مستقل لتحليل مخرجات اكتشاف مسارات الويب وإبراز الملفات الحساسة ضمن النطاق.",
  },
  {
    num: 139,
    name: "Pentest Assessment Manager",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "إدارة دورة التقييم، مرجع التصريح، النطاق المعتمد، وحالة المراجعة.",
  },
  {
    num: 140,
    name: "Pentest Evidence Collector",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "تجميع أدلة الأدوات المستقلة مع حساب بصمة SHA-256 لكل تقرير مستورد محلياً.",
  },
  {
    num: 141,
    name: "Pentest Report Generator",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "توليد تقرير فني وتنفيذي موحد بصيغ Markdown وJSON من النتائج المراجَعة.",
  },
  {
    num: 142,
    name: "Pentest Authorization Gate",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "بوابة تحقق مستقلة تفحص التصريح الكتابي والنطاق عبر YAML Scope Checker قبل قبول أي تقرير.",
  },
  {
    num: 143,
    name: "Pentest Result Validator",
    layer: "تكامل الاختبار المضبوط",
    status: "IMPLEMENTED",
    location: "جناح Pentest",
    note: "مراجعة وتصنيف النتائج إلى مؤكدة بدليل / محتملة / إيجابية كاذبة / قيد المراجعة.",
  },
];

export const MASTER_CAPABILITY_CATALOG_143: CatalogCapabilityItem[] = [
  ...MASTER_CAPABILITY_CATALOG_134,
  ...NEW_ITEMS_135_TO_143,
];
