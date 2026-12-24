import { useMemo, useRef, useState } from 'react';
import { Copy, Download, RotateCcw, Upload } from 'lucide-react';
import type { HisnPolicy } from '../types/policy';
import { createAdminAuth, downloadTextFile } from '../utils/crypto';
import { generateInstallerScript } from '../utils/installerGenerator';

interface SecurityExportViewProps {
  policy: HisnPolicy;
  onUpdatePolicy: (
    updater: (prev: HisnPolicy) => HisnPolicy,
    log?: { type: 'policy_change'; target: string; detail: string; severity?: 'info' | 'warn' }
  ) => void;
  onReplacePolicy: (next: HisnPolicy) => void;
  onResetPolicy: () => void;
  onNotify: (msg: string) => void;
}

const CTL_COMMANDS = [
  { cmd: 'sudo bash install-hisn-fedora.sh', desc: 'تثبيت أو تحديث حصن فيدورا' },
  { cmd: 'hisn-fedora', desc: 'فتح تطبيق سطح المكتب الأصلي' },
  { cmd: 'sudo hisn-ctl status', desc: 'عرض الحالة السريعة والخدمات' },
  { cmd: 'sudo hisn-ctl diagnose', desc: 'تشخيص شامل للأخطاء والملفات' },
  { cmd: 'sudo hisn-ctl logs', desc: 'عرض آخر السجلات من SQLite' },
  { cmd: 'sudo hisn-ctl export-logs --format json > usage.json', desc: 'تصدير السجلات JSON' },
  { cmd: 'sudo hisn-ctl unlock', desc: 'فك القفل مؤقتًا بكلمة مرور المشرف' },
  { cmd: 'sudo hisn-ctl lock', desc: 'إعادة القفل الصارم chattr +i' },
  { cmd: 'sudo hisn-ctl uninstall', desc: 'إزالة آمنة واستعادة /etc/hosts الأصلي' },
];

export function SecurityExportView({
  policy,
  onUpdatePolicy,
  onReplacePolicy,
  onResetPolicy,
  onNotify,
}: SecurityExportViewProps) {
  const [pw1, setPw1] = useState('');
  const [pw2, setPw2] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [hashing, setHashing] = useState(false);
  const [showPreview, setShowPreview] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const scriptText = useMemo(() => generateInstallerScript(policy), [policy]);
  const scriptLines = useMemo(() => scriptText.split('\n').length, [scriptText]);

  const handleSetPassword = async () => {
    if (pw1.length < 8) {
      onNotify('كلمة مرور المشرف يجب أن تكون 8 أحرف على الأقل.');
      return;
    }
    if (pw1 !== pw2) {
      onNotify('كلمتا المرور غير متطابقتين.');
      return;
    }
    if (recoveryKey && recoveryKey.trim().length > 0 && recoveryKey.trim().length < 8) {
      onNotify('مفتاح الاسترداد يجب أن يكون 8 أحرف على الأقل أو اتركه فارغًا.');
      return;
    }
    setHashing(true);
    try {
      const auth = await createAdminAuth(pw1, recoveryKey);
      onUpdatePolicy(
        (prev) => ({ ...prev, adminAuth: auth }),
        {
          type: 'policy_change',
          target: 'adminAuth',
          detail: auth.recoveryHashHex
            ? 'تم تشفير وتضمين كلمة مرور المشرف ومفتاح الاسترداد (PBKDF2-SHA256).'
            : 'تم تشفير وتضمين كلمة مرور المشرف (PBKDF2-SHA256).',
        }
      );
      setPw1('');
      setPw2('');
      setRecoveryKey('');
      onNotify('تم حفظ تجزئة PBKDF2-SHA256 داخل السياسة بنجاح.');
    } finally {
      setHashing(false);
    }
  };

  const handleClearPassword = () => {
    onUpdatePolicy(
      (prev) => ({
        ...prev,
        adminAuth: {
          algorithm: 'PBKDF2-HMAC-SHA256',
          iterations: 120000,
          saltHex: '',
          hashHex: '',
          recoveryHashHex: '',
          hasPassword: false,
        },
      }),
      {
        type: 'policy_change',
        target: 'adminAuth',
        detail: 'إزالة كلمة مرور المشرف من السياسة المُصدَّرة.',
        severity: 'warn',
      }
    );
    onNotify('تمت إزالة كلمة المرور من السكريبت (يمكنك تعيينها لاحقًا من التطبيق على فيدورا).');
  };

  const handleCopy = async (text: string, msg: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotify(msg);
    } catch {
      onNotify('تعذّر النسخ التلقائي — يمكنك التحديد والنسخ يدويًا.');
    }
  };

  const handleDownloadInstaller = () => {
    downloadTextFile('install-hisn-fedora.sh', scriptText, 'text/x-shellscript;charset=utf-8');
    onNotify('تم تحميل install-hisn-fedora.sh بنجاح.');
  };

  const handleExportPolicy = () => {
    downloadTextFile(
      'hisn-fedora-policy.json',
      JSON.stringify(policy, null, 2),
      'application/json;charset=utf-8'
    );
    onNotify('تم تصدير ملف hisn-fedora-policy.json.');
  };

  const handleImportPolicy = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Partial<HisnPolicy>;
      if (!Array.isArray(parsed.sites) || !Array.isArray(parsed.apps)) {
        onNotify('ملف السياسة غير صالح.');
        return;
      }
      onReplacePolicy({
        ...policy,
        ...parsed,
        vpn: { ...policy.vpn, ...(parsed.vpn || {}) },
        tamper: { ...policy.tamper, ...(parsed.tamper || {}) },
        adminAuth: { ...policy.adminAuth, ...(parsed.adminAuth || {}) },
        updatedAt: new Date().toISOString(),
      });
      onNotify('تم استيراد السياسة بنجاح.');
    } catch {
      onNotify('تعذّر قراءة ملف JSON.');
    } finally {
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
          أمان المشرف وتوليد مثبّت فيدورا
        </h1>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
          يتم توليد سكريبت Bash كامل وجاهز للتشغيل على Fedora 39–42 ويحترم جميع إعداداتك الحالية.
        </p>
      </div>

      {/* Primary Installer Export Card */}
      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-[#E2E6EC] dark:border-[#223047]">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              install-hisn-fedora.sh
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
              <span className="font-mono-ltr tabular-nums">{scriptLines}</span> سطر
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span className="font-mono-ltr tabular-nums">{policy.sites.filter((s) => s.enabled).length}</span> موقع محظور
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span className="font-mono-ltr tabular-nums">{policy.apps.filter((a) => a.enabled).length}</span> تطبيق مراقب
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>{policy.adminAuth.hasPassword ? 'محمي بكلمة مرور مشفّرة' : 'بدون كلمة مرور أولية'}</span>
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleDownloadInstaller}
              className="inline-flex items-center gap-2 rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-sm font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              تحميل المثبّت (.sh)
            </button>
            <button
              type="button"
              onClick={() => handleCopy(scriptText, 'تم نسخ سكريبت التثبيت بالكامل.')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              نسخ السكريبت
            </button>
            <button
              type="button"
              onClick={() => setShowPreview((v) => !v)}
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
            >
              {showPreview ? 'إخفاء المعاينة' : 'معاينة الكود'}
            </button>
          </div>
        </div>

        <div className="pt-4 flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleExportPolicy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            تصدير policy.json
          </button>
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            استيراد policy.json
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={(e) => handleImportPolicy(e.target.files?.[0])}
          />
          <button
            type="button"
            onClick={onResetPolicy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 whitespace-nowrap cursor-pointer ms-auto"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            استعادة السياسة الأصلية
          </button>
        </div>

        {showPreview && (
          <pre
            dir="ltr"
            className="mt-4 max-h-96 overflow-auto rounded-lg bg-[#0F172A] text-[#E2E8F0] p-4 text-xs leading-relaxed font-mono-ltr"
          >
            {scriptText.slice(0, 12000)}
            {scriptText.length > 12000 ? '\n\n... (تم اختصار المعاينة — التحميل والنسخ يشملان السكريبت بالكامل)' : ''}
          </pre>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Admin password setup */}
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="flex items-center justify-between gap-4 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                كلمة مرور المشرف ومفتاح الاسترداد
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                تُشفَّر محليًا في المتصفح عبر <span className="font-mono-ltr">PBKDF2-HMAC-SHA256</span> ولا تُغادر جهازك.
              </p>
            </div>
            <span
              className={`text-xs font-semibold shrink-0 ${
                policy.adminAuth.hasPassword
                  ? 'text-[#15803D] dark:text-[#4ADE80]'
                  : 'text-[#B45309] dark:text-[#FBBF24]'
              }`}
            >
              {policy.adminAuth.hasPassword ? 'مضبوطة' : 'غير مضبوطة'}
            </span>
          </div>

          <div className="flex flex-col gap-3">
            <input
              type="password"
              value={pw1}
              onChange={(e) => setPw1(e.target.value)}
              placeholder="كلمة مرور المشرف (8 أحرف فأكثر)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="password"
              value={pw2}
              onChange={(e) => setPw2(e.target.value)}
              placeholder="تأكيد كلمة المرور"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="password"
              value={recoveryKey}
              onChange={(e) => setRecoveryKey(e.target.value)}
              placeholder="مفتاح الاسترداد للقفل النهائي (اختياري، 8+ أحرف)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={hashing}
                onClick={handleSetPassword}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] disabled:opacity-50 cursor-pointer"
              >
                {hashing
                  ? 'جاري التشفير...'
                  : policy.adminAuth.hasPassword
                  ? 'تحديث كلمة المرور'
                  : 'تشفير وتضمين كلمة المرور'}
              </button>
              {policy.adminAuth.hasPassword && (
                <button
                  type="button"
                  onClick={handleClearPassword}
                  className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
                >
                  إزالة كلمة المرور
                </button>
              )}
            </div>
          </div>
        </section>

        {/* CLI reference */}
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 mb-2 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              أوامر الطرفية بعد التثبيت
            </h2>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {CTL_COMMANDS.map((item) => (
              <div
                key={item.cmd}
                className="flex items-center justify-between gap-3 py-2.5"
              >
                <div className="min-w-0">
                  <div className="font-mono-ltr text-xs text-[#0F172A] dark:text-[#F1F5F9] truncate">
                    {item.cmd}
                  </div>
                  <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                    {item.desc}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy(item.cmd, 'تم نسخ الأمر.')}
                  className="rounded-md border border-[#E2E6EC] dark:border-[#223047] p-1.5 text-[#475569] dark:text-[#94A3B8] hover:text-[#0F172A] dark:hover:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] shrink-0 cursor-pointer"
                  aria-label={`نسخ ${item.cmd}`}
                >
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
