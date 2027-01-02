import React, { useEffect, useState } from 'react';
import { Download, ExternalLink } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useToast } from '../../../../context/ToastContext';
import { productsService } from '../../services/productsService';

const LANGUAGES = ['en', 'da'];
const buttonClass = 'inline-flex items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50';

// ReleaseUserPage offers what the users of a release are told (CRA Annex II) as
// a page to print and as files, and says what is not on it yet.
export const ReleaseUserPage = ({ productId, release }) => {
  const { t, i18n } = useTranslation('compliance');
  const { showError } = useToast();
  const [language, setLanguage] = useState(i18n?.language?.startsWith('da') ? 'da' : 'en');
  const [missing, setMissing] = useState(null); // numbers of points; null while unknown
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setMissing(null);
    productsService.userInformation(productId)
      .then((data) => {
        if (!cancelled) setMissing((data.points || []).filter((p) => p.status === 'missing' || (p.point === 7 && !release.support_until)).map((p) => p.point));
      })
      .catch(() => {}); // the page itself can still be opened
    return () => { cancelled = true; };
  }, [productId, release.support_until]);

  const run = async (fn) => {
    setBusy(true);
    try {
      await fn();
    } catch {
      showError(t('products.userPage.failed'));
    } finally {
      setBusy(false);
    }
  };

  const open = () => {
    // Opened at once: a browser blocks windows that open after a wait
    const win = window.open('', '_blank');
    if (!win) {
      showError(t('products.userPage.blocked'));
      return;
    }
    run(async () => {
      try {
        const html = await productsService.userPage(productId, release.id, language);
        const url = window.URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
        win.opener = null;
        win.location.replace(url);
        window.setTimeout(() => window.URL.revokeObjectURL(url), 60000);
      } catch (err) {
        win.close();
        throw err;
      }
    });
  };

  return (
    <section aria-labelledby="release-user-page" className="space-y-3 rounded-xl border border-gray-200 bg-white p-5 text-sm">
      <div>
        <h2 id="release-user-page" className="text-lg font-semibold text-gray-900">{t('products.userPage.title')}</h2>
        <p className="max-w-3xl text-gray-600">{t('products.userPage.help')}</p>
      </div>
      {missing?.length > 0 && <p className="text-amber-700">{t('products.userPage.missing', { points: missing.join(', ') })}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <label htmlFor="user-page-language" className="font-medium text-gray-900">{t('products.userPage.language')}</label>
        <select id="user-page-language" value={language} onChange={(e) => setLanguage(e.target.value)} className="rounded-lg border border-gray-300 px-3 py-2">
          {LANGUAGES.map((l) => <option key={l} value={l}>{t(`products.userPage.languages.${l}`)}</option>)}
        </select>
        <button type="button" onClick={open} disabled={busy} className={buttonClass}>
          <ExternalLink className="h-4 w-4" aria-hidden="true" />{t('products.userPage.open')}
        </button>
        <button type="button" onClick={() => run(() => productsService.downloadUserPage(productId, release.id, 'html', language))} disabled={busy} className={buttonClass}>
          <Download className="h-4 w-4" aria-hidden="true" />{t('products.userPage.html')}
        </button>
        <button type="button" onClick={() => run(() => productsService.downloadUserPage(productId, release.id, 'json', language))} disabled={busy} className={buttonClass}>
          <Download className="h-4 w-4" aria-hidden="true" />{t('products.userPage.json')}
        </button>
      </div>
    </section>
  );
};

export default ReleaseUserPage;
