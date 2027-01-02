import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowLeft, Download, FileArchive, FileText, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import { useDashboard } from '../../../../context/DashboardContext/useDashboard';
import { useToast } from '../../../../context/ToastContext';
import {
  productsService,
  productErrorKey,
  DECISION_STYLES,
  VULN_STATUS_STYLES,
} from '../../services/productsService';
import { ProductDialog } from './ProductDialog';
import { ReleaseDialog } from './ReleaseDialog';
import { ProductProjects } from './ProductProjects';
import { ProductUserInformation } from './ProductUserInformation';
import { ReleaseProtection } from './ReleaseProtection';
import { ReleaseUserPage } from './ReleaseUserPage';
import { IfAllowed } from '../../../access/IfAllowed';
import { ACCESS } from '../../../access/screenAccess';
import { shortLabel } from '../../../../utils/shorten';
import { paidPanel } from '../../../../extension';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

// The documents and frozen files of a release, if this build has them
const TechnicalFiles = paidPanel('release-technical-files');
// The security advisories of a product, too
const Advisories = paidPanel('product-advisories');
// Its cybersecurity risk assessment
const RiskAssessment = paidPanel('product-risk-assessment');
// The public address for the advisories, which belongs to the whole tenant
const PublicAdvisories = paidPanel('public-advisories');

const formatDate = (value) => {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString(undefined, { timeZone: 'UTC' });
};

const Badge = ({ className, children }) => (
  <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${className}`}>{children}</span>
);

const buttonClass = 'inline-flex items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50';
const primaryClass = 'inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700';

// useDownload runs a download and reports failures (403 = the license or role
// does not include it) as a toast.
const useDownload = () => {
  const { t } = useTranslation('compliance');
  const { showDeleted, showError } = useToast();
  const [busy, setBusy] = useState(null);
  const run = async (key, fn) => {
    setBusy(key);
    try {
      await fn();
    } catch (err) {
      showError(err?.status === 403 ? t('products.errors.downloadForbidden') : t('products.errors.download'));
    } finally {
      setBusy(null);
    }
  };
  return [busy, run];
};

// ProductsPage is where CRA products live: what is placed on the market, its
// category and support period, its releases and the artifacts each release
// is built from. From a release come the OpenVEX document, CSAF advisories
// and the Annex VII technical file.
export const ProductsPage = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const productId = searchParams.get('product');
  const releaseId = searchParams.get('release');
  const advisory = Advisories ? searchParams.get('advisory') : null; // a vulnerability ID
  const risks = Boolean(RiskAssessment) && searchParams.has('risks');

  const go = (next) => {
    const params = new URLSearchParams();
    if (next.product) params.set('product', next.product);
    if (next.release) params.set('release', next.release);
    if (next.advisory) params.set('advisory', next.advisory);
    if (next.risks) params.set('risks', '1');
    setSearchParams(params);
  };

  if (productId && releaseId) {
    return <ReleaseView productId={productId} releaseId={releaseId} onBack={() => go({ product: productId })} onRisks={() => go({ product: productId, risks: true })} />;
  }
  if (productId) {
    return (
      <ProductView
        productId={productId} advisory={advisory} risks={risks} onBack={() => go({})}
        onOpenRelease={(id) => go({ product: productId, release: id })} onAdvisory={(id) => go({ product: productId, advisory: id })} onRisks={() => go({ product: productId, risks: true })}
      />
    );
  }
  return <ProductList onOpen={(id) => go({ product: id })} />;
};

const ProductList = ({ onOpen }) => {
  const { t } = useTranslation('compliance');
  const [products, setProducts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await productsService.list();
      setProducts(data?.products || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="space-y-6 p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900">{t('products.title')}</h1>
          <p className="mt-1 max-w-3xl text-sm text-gray-600">{t('products.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={load} className={buttonClass}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            {t('products.refresh')}
          </button>
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" onClick={() => setCreating(true)} className={primaryClass}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t('products.create')}
            </button>
          </IfAllowed>
        </div>
      </header>

      {error && (
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{t('products.loadFailed')}</p>
      )}

      <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white">
        <table className="min-w-full divide-y divide-gray-200 text-sm">
          <thead className="bg-gray-50 text-left text-xs font-medium uppercase tracking-wide text-gray-500">
            <tr>
              <th scope="col" className="px-4 py-3">{t('products.columns.name')}</th>
              <th scope="col" className="px-4 py-3">{t('products.columns.category')}</th>
              <th scope="col" className="px-4 py-3">{t('products.columns.latest')}</th>
              <th scope="col" className="px-4 py-3">{t('products.columns.supported')}</th>
              <th scope="col" className="px-4 py-3">{t('products.columns.supportPeriod')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {loading && (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-gray-500">{t('products.loading')}</td></tr>
            )}
            {!loading && products.length === 0 && !error && (
              <tr><td colSpan={5} className="px-4 py-8 text-center text-gray-500">{t('products.empty')}</td></tr>
            )}
            {!loading && products.map((p) => (
              <tr key={p.id} className="hover:bg-gray-50">
                <td className="px-4 py-3">
                  <button type="button" onClick={() => onOpen(p.id)} className="font-medium text-blue-700 hover:underline">
                    {p.name}
                  </button>
                  {p.manufacturer && <div className="text-xs text-gray-500">{p.manufacturer}</div>}
                </td>
                <td className="px-4 py-3">{t(`products.category.${p.category}`)}</td>
                <td className="px-4 py-3">{p.latest_version || '—'}</td>
                <td className="px-4 py-3">{t('products.releaseCount', { count: p.supported_release_count, total: p.release_count })}</td>
                <td className="px-4 py-3">{t('products.months', { count: p.support_period_months })}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {PublicAdvisories && <Suspense fallback={null}><PublicAdvisories /></Suspense>}

      <ProductDialog open={creating} onClose={() => setCreating(false)} onSaved={(p) => onOpen(p.id)} />
    </div>
  );
};

const ProductView = ({ productId, advisory, risks, onBack, onOpenRelease, onAdvisory, onRisks }) => {
  const { t } = useTranslation('compliance');
  const { showDeleted, showError } = useToast();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [chosen, setTab] = useState('releases');
  const tab = advisory ? 'advisories' : risks ? 'risks' : chosen;
  const unsaved = useRef(false); // text in an advisory, the risk assessment or the user information
  const [editing, setEditing] = useState(false);
  const [releaseDialog, setReleaseDialog] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      setData(await productsService.get(productId));
    } catch (err) {
      setError(err);
    }
  }, [productId]);

  useEffect(() => {
    load();
  }, [load]);

  const setUnsaved = useCallback((value) => { unsaved.current = value; }, []);
  // leave asks before unsaved text is lost
  const leave = async (next) => {
    if (unsaved.current && !(await confirmAction({ action: 'discard', title: t('products.unsaved'), message: t({ risks: 'products.unsavedRisks', userInfo: 'products.unsavedUserInfo' }[tab] || 'products.unsavedNote') }))) return;
    unsaved.current = false;
    next();
  };
  const openAdvisory = (id) => leave(() => { setTab('advisories'); onAdvisory(id); });

  if (error) {
    return (
      <div className="p-6">
        <button type="button" onClick={onBack} className={buttonClass}><ArrowLeft className="h-4 w-4" aria-hidden="true" />{t('products.back')}</button>
        <p role="alert" className="mt-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{t(productErrorKey(error))}</p>
      </div>
    );
  }
  if (!data) return <p className="p-6 text-gray-500" aria-busy="true">{t('products.loading')}</p>;

  const { product, releases = [], projects = [] } = data;

  const handleDelete = async () => {
    if (!(await confirmAction({ action: 'delete', title: t('products.deleteConfirm', { name: product.name }), message: t('products.deleteConfirmNote') }))) return;
    try {
      await productsService.remove(product.id);
      showDeleted(t('products.deleted', { name: product.name }));
      onBack();
    } catch (err) {
      showError(t(productErrorKey(err)));
    }
  };

  return (
    <div className="space-y-6 p-6">
      <button type="button" onClick={() => leave(onBack)} className="inline-flex items-center gap-1 text-sm text-blue-700 hover:underline">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />{t('products.back')}
      </button>
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900">{product.name}</h1>
          {product.intended_purpose && <p className="mt-1 max-w-3xl text-sm text-gray-600">{product.intended_purpose}</p>}
        </div>
        <div className="flex gap-2">
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" onClick={() => setEditing(true)} className={buttonClass}><Pencil className="h-4 w-4" aria-hidden="true" />{t('products.edit')}</button>
          </IfAllowed>
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" onClick={handleDelete} className={buttonClass}><Trash2 className="h-4 w-4" aria-hidden="true" />{t('products.delete')}</button>
          </IfAllowed>
        </div>
      </header>

      <dl className="grid grid-cols-1 gap-4 rounded-xl border border-gray-200 bg-white p-5 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <dt className="text-gray-500">{t('products.fields.category')}</dt>
          <dd className="font-medium text-gray-900">{t(`products.category.${product.category}`)}</dd>
        </div>
        <div>
          <dt className="text-gray-500">{t('products.fields.supportPeriod')}</dt>
          <dd className="font-medium text-gray-900">{t('products.months', { count: product.support_period_months })}</dd>
        </div>
        <div>
          <dt className="text-gray-500">{t('products.fields.manufacturer')}</dt>
          <dd className="font-medium text-gray-900">{product.manufacturer || '—'}</dd>
        </div>
        <div>
          <dt className="text-gray-500">{t('products.fields.securityContact')}</dt>
          <dd className="font-medium text-gray-900">{product.security_contact || <span className="text-amber-700">{t('products.missingContact')}</span>}</dd>
        </div>
        <div className="sm:col-span-2 lg:col-span-4">
          <dt className="text-gray-500">{t('products.fields.conformityRoute')}</dt>
          <dd className="text-gray-900">{t(`products.route.${product.category}`)}</dd>
        </div>
      </dl>

      <ProductProjects productId={product.id} projects={projects} onChange={(next) => setData((d) => ({ ...d, projects: next }))} />

      <div className="flex gap-1 border-b border-gray-200" role="tablist" aria-label={product.name}>
        {['releases', 'vulnerabilities', 'userInfo', ...(Advisories ? ['advisories'] : []), ...(RiskAssessment ? ['risks'] : [])].map((id) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => (id === tab && (id === 'risks' || id === 'userInfo')) || leave(() => { if (id === 'risks') { onRisks(); return; } setTab(id); if (advisory || risks) onAdvisory(null); })}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium ${tab === id ? 'border-blue-600 text-blue-700' : 'border-transparent text-gray-600 hover:text-gray-900'}`}
          >
            {t(`products.tabs.${id}`)}
          </button>
        ))}
      </div>

      {tab === 'advisories' && Advisories && (
        <Suspense fallback={<p className="text-gray-500" aria-busy="true">{t('products.loading')}</p>}>
          <Advisories productId={product.id} vulnerabilityId={advisory} onOpen={openAdvisory} onUnsaved={setUnsaved} />
        </Suspense>
      )}
      {tab === 'risks' && (
        <Suspense fallback={<p className="text-gray-500" aria-busy="true">{t('products.loading')}</p>}>
          <RiskAssessment productId={product.id} onUnsaved={setUnsaved} />
        </Suspense>
      )}
      {tab === 'userInfo' && <ProductUserInformation productId={product.id} updatedAt={product.updated_at} onUnsaved={setUnsaved} />}
      {tab === 'vulnerabilities' && <ProductVulnerabilities product={product} onAdvisory={Advisories && openAdvisory} />}
      {tab === 'releases' && (
        <section className="space-y-3">
          <div className="flex justify-end">
            <button type="button" onClick={() => setReleaseDialog(true)} className={primaryClass}>
              <Plus className="h-4 w-4" aria-hidden="true" />{t('products.release.create')}
            </button>
          </div>
          <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white">
            <table className="min-w-full divide-y divide-gray-200 text-sm">
              <thead className="bg-gray-50 text-left text-xs font-medium uppercase tracking-wide text-gray-500">
                <tr>
                  <th scope="col" className="px-4 py-3">{t('products.release.version')}</th>
                  <th scope="col" className="px-4 py-3">{t('products.release.status')}</th>
                  <th scope="col" className="px-4 py-3">{t('products.release.releasedAt')}</th>
                  <th scope="col" className="px-4 py-3">{t('products.release.supportUntil')}</th>
                  <th scope="col" className="px-4 py-3">{t('products.release.artifacts')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {releases.length === 0 && (
                  <tr><td colSpan={5} className="px-4 py-8 text-center text-gray-500">{t('products.release.empty')}</td></tr>
                )}
                {releases.map((r) => (
                  <tr key={r.id} className="hover:bg-gray-50">
                    <td className="px-4 py-3">
                      <button type="button" onClick={() => onOpenRelease(r.id)} className="font-medium text-blue-700 hover:underline">{r.version}</button>
                    </td>
                    <td className="px-4 py-3">{t(`products.releaseStatus.${r.status}`)}</td>
                    <td className="px-4 py-3">{formatDate(r.released_at) || '—'}</td>
                    <td className="px-4 py-3">
                      {formatDate(r.support_until) || '—'}{' '}
                      {r.support_status === 'end_of_support' && <Badge className="border-gray-300 bg-gray-100 text-gray-700">{t('products.endOfSupport')}</Badge>}
                    </td>
                    <td className="px-4 py-3">{r.artifact_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <ProductDialog open={editing} product={product} onClose={() => setEditing(false)} onSaved={load} />
      <ReleaseDialog
        open={releaseDialog}
        product={product}
        onClose={() => setReleaseDialog(false)}
        onSaved={(r) => { load(); onOpenRelease(r.id); }}
      />
    </div>
  );
};

const ProductVulnerabilities = ({ product, onAdvisory }) => {
  const { t } = useTranslation('compliance');
  const [vulns, setVulns] = useState(null);
  const [error, setError] = useState(null);
  const [busy, download] = useDownload();

  useEffect(() => {
    let cancelled = false;
    productsService.vulnerabilities(product.id)
      .then((data) => { if (!cancelled) setVulns(data?.vulnerabilities || []); })
      .catch((err) => { if (!cancelled) setError(err); });
    return () => { cancelled = true; };
  }, [product.id]);

  if (error) return <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{t('products.loadFailed')}</p>;
  if (!vulns) return <p className="text-gray-500" aria-busy="true">{t('products.loading')}</p>;

  return (
    <section className="space-y-3">
      <p className="text-sm text-gray-600">{t('products.vulns.help')}</p>
      <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white">
        <table className="min-w-full divide-y divide-gray-200 text-sm">
          <thead className="bg-gray-50 text-left text-xs font-medium uppercase tracking-wide text-gray-500">
            <tr>
              <th scope="col" className="px-4 py-3">{t('products.vulns.vulnerability')}</th>
              <th scope="col" className="px-4 py-3">{t('products.vulns.severity')}</th>
              <th scope="col" className="px-4 py-3">{t('products.vulns.releases')}</th>
              <th scope="col" className="px-4 py-3"><span className="sr-only">{t('products.vulns.actions')}</span></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {vulns.length === 0 && (
              <tr><td colSpan={4} className="px-4 py-8 text-center text-gray-500">{t('products.vulns.empty')}</td></tr>
            )}
            {vulns.map((v) => (
              <tr key={v.vulnerability_id}>
                <td className="px-4 py-3">
                  <div className="font-medium text-gray-900">{v.vulnerability_id}</div>
                  {v.title && <div className="text-xs text-gray-500">{v.title}</div>}
                </td>
                <td className="px-4 py-3 capitalize">{v.severity || '—'}</td>
                <td className="px-4 py-3">
                  <div className="flex flex-wrap gap-1">
                    {(v.releases || []).map((r) => (
                      <Badge key={r.release_id} className={VULN_STATUS_STYLES[r.status] || ''}>
                        {r.version}: {t(`products.vulnStatus.${r.status}`)}
                      </Badge>
                    ))}
                  </div>
                </td>
                <td className="space-x-2 whitespace-nowrap px-4 py-3 text-right">
                  {onAdvisory && (
                    <button type="button" className={buttonClass} onClick={() => onAdvisory(v.vulnerability_id)} aria-label={t('products.vulns.advisoryFor', { id: v.vulnerability_id })}>
                      <FileText className="h-4 w-4" aria-hidden="true" />{t('products.vulns.advisory')}
                    </button>
                  )}
                  <button
                    type="button"
                    className={buttonClass}
                    disabled={busy === v.vulnerability_id}
                    onClick={() => download(v.vulnerability_id, () => productsService.downloadCSAF(product.id, v.vulnerability_id))}
                  >
                    <Download className="h-4 w-4" aria-hidden="true" />{t('products.vulns.csaf')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};

const CHECKLIST_STYLES = {
  included: 'border-green-200 bg-green-50 text-green-800',
  partial: 'border-amber-200 bg-amber-50 text-amber-800',
  missing: 'border-red-200 bg-red-50 text-red-700',
  manufacturer: 'border-gray-300 bg-gray-100 text-gray-700',
};

const ReleaseView = ({ productId, releaseId, onBack, onRisks }) => {
  const { t } = useTranslation('compliance');
  const { openArtifact } = useDashboard();
  const { showDeleted, showError } = useToast();
  const [data, setData] = useState(null);
  const [product, setProduct] = useState(null);
  const [checklist, setChecklist] = useState(null);
  const [checklistError, setChecklistError] = useState(null);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(false);
  const [adding, setAdding] = useState(null); // the kind of document to add
  const [busy, download] = useDownload();

  const load = useCallback(async () => {
    setError(null);
    try {
      const [release, prod] = await Promise.all([
        productsService.getRelease(productId, releaseId),
        productsService.get(productId),
      ]);
      setData(release);
      setProduct(prod?.product || null);
    } catch (err) {
      setError(err);
    }
    try {
      const list = await productsService.checklist(productId, releaseId);
      setChecklist(list?.items || []);
      setChecklistError(null);
    } catch (err) {
      setChecklistError(err);
    }
  }, [productId, releaseId]);

  useEffect(() => {
    load();
  }, [load]);

  if (error) {
    return (
      <div className="p-6">
        <button type="button" onClick={onBack} className={buttonClass}><ArrowLeft className="h-4 w-4" aria-hidden="true" />{t('products.backToProduct')}</button>
        <p role="alert" className="mt-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{t(productErrorKey(error))}</p>
      </div>
    );
  }
  if (!data || !product) return <p className="p-6 text-gray-500" aria-busy="true">{t('products.loading')}</p>;

  const { release, artifacts = [], decision, builds = [] } = data;

  const handleDelete = async () => {
    if (!(await confirmAction({ action: 'delete', title: t('products.release.deleteConfirm', { version: release.version }), message: t('products.release.deleteConfirmNote') }))) return;
    try {
      await productsService.removeRelease(productId, releaseId);
      showDeleted(t('products.release.deleted', { version: release.version }));
      onBack();
    } catch (err) {
      showError(t(productErrorKey(err)));
    }
  };

  return (
    <div className="space-y-6 p-6">
      <button type="button" onClick={onBack} className="inline-flex items-center gap-1 text-sm text-blue-700 hover:underline">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />{t('products.backTo', { name: product.name })}
      </button>
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900">{product.name} {release.version}</h1>
          <p className="mt-1 text-sm text-gray-600">
            {t(`products.releaseStatus.${release.status}`)}
            {release.released_at && ` · ${t('products.release.releasedOn', { date: formatDate(release.released_at) })}`}
            {release.support_until && ` · ${t('products.release.supportedUntil', { date: formatDate(release.support_until) })}`}
          </p>
          {builds.length > 0 && (
            <p className="mt-1 text-sm text-gray-600">{t('products.release.madeFrom', { builds: builds.map((b) => `${b.project} #${b.number}`).join(', ') })}</p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {decision && <Badge className={DECISION_STYLES[decision] || ''}>{t(`products.decision.${decision}`)}</Badge>}
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" onClick={() => setEditing(true)} className={buttonClass}><Pencil className="h-4 w-4" aria-hidden="true" />{t('products.edit')}</button>
          </IfAllowed>
          <button
            type="button"
            className={buttonClass}
            disabled={busy === 'vex'}
            onClick={() => download('vex', () => productsService.downloadReleaseVEX(productId, releaseId))}
          >
            <Download className="h-4 w-4" aria-hidden="true" />{t('products.release.vex')}
          </button>
          <button
            type="button"
            className={primaryClass}
            disabled={busy === 'file'}
            onClick={() => download('file', () => productsService.downloadTechnicalFile(productId, releaseId))}
          >
            <FileArchive className="h-4 w-4" aria-hidden="true" />{busy === 'file' ? t('products.release.preparing') : t('products.release.technicalFile')}
          </button>
          <IfAllowed need={ACCESS.MANAGE_SECURITY}>
            <button type="button" onClick={handleDelete} disabled={release.protected} title={release.protected ? t('products.errors.protected') : undefined} className={buttonClass}><Trash2 className="h-4 w-4" aria-hidden="true" />{t('products.delete')}</button>
          </IfAllowed>
        </div>
      </header>

      <ReleaseProtection productId={productId} release={release} onChange={load} />

      <section aria-labelledby="release-artifacts" className="space-y-2">
        <h2 id="release-artifacts" className="text-lg font-semibold text-gray-900">{t('products.release.artifacts')}</h2>
        <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white">
          <table className="min-w-full divide-y divide-gray-200 text-sm">
            <thead className="bg-gray-50 text-left text-xs font-medium uppercase tracking-wide text-gray-500">
              <tr>
                <th scope="col" className="px-4 py-3">{t('products.columns.artifact')}</th>
                <th scope="col" className="px-4 py-3">{t('products.columns.repository')}</th>
                <th scope="col" className="px-4 py-3">{t('products.columns.policy')}</th>
                <th scope="col" className="px-4 py-3">{t('products.columns.findings')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {artifacts.length === 0 && (
                <tr><td colSpan={4} className="px-4 py-8 text-center text-gray-500">{t('products.release.noArtifactsYet')}</td></tr>
              )}
              {artifacts.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3">
                    <button type="button" onClick={() => openArtifact(a.id, a.repository_name)} title={`${a.name} ${a.version}`} className="break-words text-left font-medium text-blue-700 hover:underline">
                      {shortLabel(a.name, a.version, ' ')}
                    </button>
                  </td>
                  <td className="px-4 py-3">{a.repository_name}</td>
                  <td className="px-4 py-3">
                    {a.decision ? <Badge className={DECISION_STYLES[a.decision] || ''}>{t(`products.decision.${a.decision}`)}</Badge> : '—'}
                  </td>
                  <td className="px-4 py-3 text-xs text-gray-700">
                    {t('products.counts', {
                      critical: a.counts?.critical || 0,
                      high: a.counts?.high || 0,
                      medium: a.counts?.medium || 0,
                      low: a.counts?.low || 0,
                    })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <ReleaseUserPage productId={productId} release={release} />

      <section aria-labelledby="release-checklist" className="space-y-2">
        <h2 id="release-checklist" className="text-lg font-semibold text-gray-900">{t('products.checklist.title')}</h2>
        <p className="text-sm text-gray-600">{t('products.checklist.help')}</p>
        {checklistError ? (
          <p className="rounded-lg border border-gray-200 bg-gray-50 p-3 text-sm text-gray-700">
            {checklistError.status === 403 ? t('products.errors.downloadForbidden') : t('products.loadFailed')}
          </p>
        ) : !checklist ? (
          <p className="text-gray-500" aria-busy="true">{t('products.loading')}</p>
        ) : (
          <ul className="divide-y divide-gray-100 rounded-xl border border-gray-200 bg-white">
            {checklist.map((item, i) => (
              <li key={`${item.ref}-${i}`} className="flex flex-wrap items-start justify-between gap-3 px-4 py-3 text-sm">
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-gray-900">{item.title}</div>
                  <div className="text-xs text-gray-500">{item.ref}{item.note ? ` · ${item.note}` : ''}</div>
                </div>
                {RiskAssessment && item.document === 'risk_assessment' && item.status !== 'included' && (
                  <button type="button" onClick={onRisks} className="text-xs font-medium text-blue-700 hover:underline">{t('products.checklist.risks')}</button>
                )}
                {TechnicalFiles && item.document && item.status !== 'included' && (
                  <IfAllowed need={ACCESS.MANAGE_SECURITY}>
                    <button type="button" onClick={() => setAdding(item.document)} aria-label={t('products.checklist.addFor', { item: item.title })} className="text-xs font-medium text-blue-700 hover:underline">
                      {t('products.checklist.add')}
                    </button>
                  </IfAllowed>
                )}
                <Badge className={CHECKLIST_STYLES[item.status] || ''}>{t(`products.checklist.status.${item.status}`)}</Badge>
              </li>
            ))}
          </ul>
        )}
      </section>

      {TechnicalFiles && (
        <Suspense fallback={null}>
          <TechnicalFiles
            productId={productId} release={release} available={Boolean(checklist) && !checklistError}
            adding={adding} onAdding={setAdding} onChange={load}
          />
        </Suspense>
      )}

      <ReleaseDialog
        open={editing}
        product={product}
        release={release}
        artifacts={artifacts}
        onClose={() => setEditing(false)}
        onSaved={load}
      />
    </div>
  );
};

export default ProductsPage;
