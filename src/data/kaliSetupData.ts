export type ShellType = "zsh" | "bash";
export type InstallMethod = "both" | "cli" | "python";
export type AuthMode = "google-oauth" | "api-key";

export interface KaliCommandItem {
  id: string;
  title: string;
  category: "recon" | "system" | "network" | "automation";
  categoryLabel: string;
  command: string;
  description: string;
  geminiPipeExample: string;
}

export const KALI_COMMANDS: KaliCommandItem[] = [
  {
    id: "nmap-service",
    title: "فحص المنافذ والخدمات النشطة",
    category: "recon",
    categoryLabel: "الاستطلاع والفحص",
    command: "nmap -sV -sC -T4 192.168.1.1",
    description:
      "يكشف عن المنافذ المفتوحة وإصدارات الخدمات وتشغيل السكربتات الافتراضية على الهدف المصرح بفحصه.",
    geminiPipeExample:
      'nmap -sV 192.168.1.1 | ask "لخص لي الخدمات المفتوحة والملاحظات المهمة"',
  },
  {
    id: "apt-repair",
    title: "تحديث النظام وإصلاح الحزم المكسورة",
    category: "system",
    categoryLabel: "إدارة النظام",
    command: "sudo apt update && sudo apt --fix-broken install -y",
    description:
      "يحدث قوائم مستودعات كالي ويعالج تعارضات الحزم والاعتماديات الناقصة تلقائياً.",
    geminiPipeExample:
      'sudo apt update 2>&1 | ask "لو فيه خطأ في المستودعات قولي أحله إزاي"',
  },
  {
    id: "ss-ports",
    title: "عرض الاتصالات والمنافذ المستمعة محلياً",
    category: "network",
    categoryLabel: "الشبكة والمراقبة",
    command: "sudo ss -tulpn",
    description:
      "يعرض كل المنافذ المفتوحة (TCP/UDP) والعمليات المرتبطة بها على جهازك بدقة وبسرعة.",
    geminiPipeExample:
      'sudo ss -tulpn | ask "هل في خدمات غير معتادة شغالة على الجهاز؟"',
  },
  {
    id: "journal-errors",
    title: "فحص أخطاء النظام والخدمات الأخيرة",
    category: "system",
    categoryLabel: "إدارة النظام",
    command: "sudo journalctl -p 3 -xb -n 40",
    description:
      "يجلب آخر 40 سجل خطأ حرج من systemd منذ آخر إقلاع لتشخيص الأعطال بسرعة.",
    geminiPipeExample:
      'sudo journalctl -p 3 -xb -n 40 | ask "اشرح الأخطاء دي واديني خطوات الحل"',
  },
  {
    id: "tcpdump-capture",
    title: "التقاط حزم HTTP/DNS على واجهة الشبكة",
    category: "network",
    categoryLabel: "الشبكة والمراقبة",
    command: "sudo tcpdump -i eth0 -n -c 25 port 53 or port 80",
    description:
      "يلتقط أول 25 حزمة DNS أو HTTP مباشرة على الواجهة eth0 بدون تحويل الأسماء.",
    geminiPipeExample:
      'sudo tcpdump -i eth0 -n -c 25 port 53 | ask "حلل طلبات الـ DNS الظاهرة"',
  },
  {
    id: "gobuster-dir",
    title: "فحص مسارات تطبيقات الويب",
    category: "recon",
    categoryLabel: "الاستطلاع والفحص",
    command:
      "gobuster dir -u http://target.local -w /usr/share/wordlists/dirb/common.txt",
    description:
      "يبحث عن المجلدات والملفات المخفية في خادم ويب محلي أو بيئة اختبار مصرح بها.",
    geminiPipeExample:
      'gobuster dir -u http://target.local -w /usr/share/wordlists/dirb/common.txt -q | ask "رتب أهم المسارات اللي محتاجة مراجعة"',
  },
  {
    id: "ufw-status",
    title: "مراجعة وتفعيل الجدار الناري UFW",
    category: "network",
    categoryLabel: "الشبكة والمراقبة",
    command: "sudo ufw status verbose",
    description:
      "يعرض قواعد الجدار الناري الحالية وحالة السماح والمنع لكل منفذ على كالي.",
    geminiPipeExample:
      'sudo ufw status verbose | ask "راجع إعدادات الجدار الناري واقترح تحسينات"',
  },
  {
    id: "zsh-alias-setup",
    title: "إضافة اختصار دائم لمساعد جمناي في Zsh",
    category: "automation",
    categoryLabel: "الأتمتة والسكربتات",
    command: `echo 'alias ai="ask"' >> ~/.zshrc && source ~/.zshrc`,
    description:
      "ينشئ اختصاراً سريعاً (ai) في طرفية كالي الافتراضية لتشغيل المساعد في أي مجلد.",
    geminiPipeExample:
      'ai "اكتبلي سكربت bash يأخذ نسخة احتياطية من مجلد /etc/nginx"',
  },
];

export const QUICK_ASSISTANT_PROMPTS = [
  {
    label: "تثبيت Gemini CLI خطوة بخطوة",
    prompt:
      "اشرحلي أبسط طريقة لتثبيت وتشغيل Gemini CLI الرسمي على Kali Linux مع Zsh وحل أي مشكلة صلاحيات في npm.",
    mode: "general" as const,
  },
  {
    label: "توصيل مخرجات Nmap بجمناي",
    prompt:
      "عايز لما أعمل فحص nmap أبعت النتيجة لجمناي مباشرة من الطرفية يلخصها بالعربي. إزاي أعمل ده؟",
    mode: "script" as const,
  },
  {
    label: "حل خطأ apt update في كالي",
    prompt:
      "عندي خطأ GPG signature أو مستودعات قديمة لما بكتب sudo apt update على Kali Linux، إيه الحل الصحيح؟",
    mode: "analyze" as const,
  },
  {
    label: "تحليل مخرجات نموذجية",
    prompt: `حلل مخرجات الطرفية دي وقولي الخطوة الجاية:
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu
80/tcp   open  http    Apache httpd 2.4.52
3306/tcp open  mysql   MySQL 8.0.32`,
    mode: "analyze" as const,
  },
];
