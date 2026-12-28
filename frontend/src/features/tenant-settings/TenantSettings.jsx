import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Settings,
  History,
  Database,
  Save,
  RotateCcw,
  Download,
  AlertTriangle,
  Clock,
  CheckCircle2,
  Mail,
  KeyRound,
  Globe,
  ShieldCheck,
  Plus,
  X,
} from 'lucide-react';
import { useTranslation } from '../../hooks/useTranslation';
import { tenantAdminApi, downloadJson } from '../../services/tenantAdminApi';
import { useToast } from '../../context/ToastContext';
import SMTPConfiguration from '../../components/SMTPConfiguration';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

// Every setting shown here is enforced by the platform. The server sends the
// schema (kind, limits, default), so this page only decides presentation.

const GROUPS = [
  { id: 'authentication', icon: ShieldCheck },
  { id: 'network', icon: Globe },
  { id: 'api_keys', icon: KeyRound },
];

const fieldKey = (key) => key.replace(/\./g, '_');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const inputClass =
  'w-full px-3 py-2 border border-gray-300 rounded-lg text-sm focus:ring-2 focus:ring-blue-500 focus:border-blue-500 disabled:bg-gray-50 disabled:text-gray-500';

// ipv4InRange reports whether an IPv4 address is inside a CIDR range; null
// when either is not IPv4 (the server decides those).
export function ipv4InRange(ip, cidr) {
  const toInt = (s) => {
    const parts = s.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
    return parts.reduce((acc, p) => acc * 256 + Number(p), 0);
  };
  const [base, bitsRaw] = cidr.split('/');
  const a = toInt(ip);
  const b = toInt(base);
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (a === null || b === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const size = 2 ** (32 - bits);
  return Math.floor(a / size) === Math.floor(b / size);
}

// changesFrom builds the patch: changed values, and null for settings reset to their default.
export function changesFrom(saved, draft, resets) {
  const out = {};
  Object.keys(draft).forEach((key) => {
    if (resets.has(key)) {
      if (saved.overridden.includes(key)) out[key] = null;
    } else if (!same(draft[key], saved.values[key])) {
      out[key] = draft[key];
    }
  });
  return out;
}

const Switch = ({ checked, disabled, onChange, label }) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={label}
    disabled={disabled}
    onClick={() => onChange(!checked)}
    className={`relative inline-flex h-6 w-11 flex-shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
      checked ? 'bg-blue-600' : 'bg-gray-300'
    }`}
  >
    <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${checked ? 'translate-x-6' : 'translate-x-1'}`} />
  </button>
);

const IpRangesEditor = ({ value, onChange, disabled, clientIp, t }) => {
  const [entry, setEntry] = useState('');
  const add = (v) => {
    const s = v.trim();
    if (!s || value.includes(s)) return;
    onChange([...value, s]);
    setEntry('');
  };
  const covered = clientIp && value.some((r) => r === clientIp || ipv4InRange(clientIp, r) === true);
  return (
    <div className="space-y-3">
      {value.length === 0 ? (
        <p className="text-sm text-gray-500">{t('policies.network.anyAddress')}</p>
      ) : (
        <ul className="flex flex-wrap gap-2" aria-label={t('policies.fields.network_allowed_ip_ranges.label')}>
          {value.map((r) => (
            <li key={r} className="inline-flex items-center gap-1 rounded-full bg-gray-100 px-3 py-1 text-sm font-mono text-gray-800">
              {r}
              {!disabled && (
                <button
                  type="button"
                  onClick={() => onChange(value.filter((x) => x !== r))}
                  className="text-gray-400 hover:text-red-600"
                  aria-label={t('policies.network.remove', { range: r })}
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {!disabled && (
        <div className="flex flex-col sm:flex-row gap-2">
          <input
            className={`${inputClass} font-mono sm:flex-1`}
            placeholder={t('policies.network.placeholder')}
            aria-label={t('policies.network.placeholder')}
            value={entry}
            onChange={(e) => setEntry(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                add(entry);
              }
            }}
          />
          <button
            type="button"
            onClick={() => add(entry)}
            disabled={!entry.trim()}
            className="px-3 py-2 border border-gray-300 rounded-lg text-sm text-gray-700 hover:bg-gray-50 disabled:opacity-50 inline-flex items-center gap-1"
          >
            <Plus className="h-4 w-4" /> {t('policies.network.add')}
          </button>
          {clientIp && !value.includes(clientIp) && (
            <button
              type="button"
              onClick={() => add(clientIp)}
              className="px-3 py-2 border border-gray-300 rounded-lg text-sm text-gray-700 hover:bg-gray-50"
            >
              {t('policies.network.addMine', { ip: clientIp })}
            </button>
          )}
        </div>
      )}
      {value.length > 0 && clientIp && !covered && (
        <div role="alert" className="flex gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-800">
          <AlertTriangle className="h-4 w-4 mt-0.5 flex-shrink-0" />
          <span>{t('policies.network.lockoutWarning', { ip: clientIp })}</span>
        </div>
      )}
    </div>
  );
};

const StatusBanner = ({ lifecycle, t }) => {
  if (!lifecycle || lifecycle.status === 'active') return null;
  const pending = lifecycle.status === 'pending_deletion';
  return (
    <div className={`rounded-lg border p-4 flex gap-3 ${pending ? 'bg-red-50 border-red-200' : 'bg-yellow-50 border-yellow-200'}`}>
      <AlertTriangle className={`h-5 w-5 flex-shrink-0 ${pending ? 'text-red-600' : 'text-yellow-600'}`} />
      <p className="text-sm text-gray-800">
        {pending
          ? t('policies.lifecycle.pendingBanner', {
              date: lifecycle.purge_after ? new Date(lifecycle.purge_after).toLocaleString() : '—',
            })
          : t('policies.lifecycle.suspendedBanner', { reason: lifecycle.suspension_reason || '' })}
      </p>
    </div>
  );
};

const TenantSettings = () => {
  const { t } = useTranslation('settings');
  const { showSuccess, showError } = useToast();
  const [tab, setTab] = useState('policies');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(null);
  const [saved, setSaved] = useState(null);
  const [draft, setDraft] = useState({});
  const [resets, setResets] = useState(new Set());
  const [reason, setReason] = useState('');
  const [problems, setProblems] = useState([]);
  const [saving, setSaving] = useState(false);
  const [lifecycle, setLifecycle] = useState(null);
  const [mfa, setMfa] = useState(null);
  const [mfaChoice, setMfaChoice] = useState('');
  const [history, setHistory] = useState({ entries: [], nextBefore: null, loaded: false });
  const [busy, setBusy] = useState(false);

  const adopt = useCallback((doc) => {
    setSaved(doc);
    setDraft({ ...doc.values });
    setResets(new Set());
    setProblems([]);
  }, []);

  const load = useCallback(async () => {
    try {
      setLoading(true);
      setLoadError(null);
      const [doc, life, mfaPolicy] = await Promise.all([
        tenantAdminApi.getSettings(),
        tenantAdminApi.getLifecycle().catch(() => null),
        tenantAdminApi.getMfaPolicy().catch(() => null),
      ]);
      adopt(doc);
      setLifecycle(life);
      setMfa(mfaPolicy);
      setMfaChoice(mfaPolicy?.policy || mfaPolicy?.effective || '');
    } catch (err) {
      // a code, not text: t changes on every render and must not be a dependency here
      setLoadError(err.status === 403 ? { forbidden: true } : { message: err.message });
    } finally {
      setLoading(false);
    }
  }, [adopt]);

  useEffect(() => {
    load();
  }, [load]);

  const loadHistory = useCallback(
    async (before) => {
      try {
        const page = await tenantAdminApi.getHistory({ before });
        setHistory((h) => ({
          entries: before ? [...h.entries, ...page.entries] : page.entries,
          nextBefore: page.nextBefore,
          loaded: true,
        }));
      } catch (err) {
        showError(err.message);
      }
    },
    [showError]
  );

  useEffect(() => {
    if (tab === 'history') loadHistory();
  }, [tab, loadHistory]);

  const defs = useMemo(() => saved?.schema || [], [saved]);
  const defOf = useCallback((key) => defs.find((d) => d.key === key), [defs]);
  const patch = useMemo(() => (saved ? changesFrom(saved, draft, resets) : {}), [saved, draft, resets]);
  const changedKeys = Object.keys(patch);
  const readOnly = Boolean(lifecycle && lifecycle.status !== 'active');

  const label = (key) => t(`policies.fields.${fieldKey(key)}.label`);

  const formatValue = (key, value) => {
    if (key.startsWith('legacy.')) return '';
    const def = defOf(key);
    if (value === null || value === undefined) return '—';
    if (typeof value === 'boolean') return value ? t('policies.values.on') : t('policies.values.off');
    if (Array.isArray(value)) return value.length ? value.join(', ') : t('policies.values.anyAddress');
    if (def?.key === 'api_keys.max_lifetime_days' && value === 0) return t('policies.values.noLimit');
    return def?.unit ? t(`policies.units.${def.unit}`, { count: value }) : String(value);
  };

  const setValue = (key, value) => {
    setDraft((d) => ({ ...d, [key]: value }));
    setResets((r) => {
      if (!r.has(key)) return r;
      const n = new Set(r);
      n.delete(key);
      return n;
    });
  };

  const resetToDefault = (def) => {
    setDraft((d) => ({ ...d, [def.key]: def.default }));
    setResets((r) => new Set(r).add(def.key));
  };

  const handleSave = async () => {
    setSaving(true);
    setProblems([]);
    try {
      const doc = await tenantAdminApi.patchSettings(saved.version, patch, reason.trim());
      adopt(doc);
      setReason('');
      setHistory((h) => ({ ...h, loaded: false }));
      showSuccess(t('policies.messages.saved', { version: doc.version }));
    } catch (err) {
      if (err.status === 409) {
        showError(t('policies.messages.conflict'));
        await load();
      } else if (err.status === 422) {
        setProblems(err.details.length ? err.details : [err.message]);
      } else if (err.status === 423) {
        showError(t('policies.messages.locked'));
      } else {
        showError(err.message);
      }
    } finally {
      setSaving(false);
    }
  };

  const handleMfa = async () => {
    try {
      setBusy(true);
      const res = await tenantAdminApi.setMfaPolicy(mfaChoice);
      setMfa(res);
      showSuccess(t('policies.mfa.saved'));
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async (entry) => {
    if (!(await confirmAction({ action: 'restore', title: t('policies.history.confirmRestore', { date: new Date(entry.created_at).toLocaleString() }) }))) return;
    try {
      setBusy(true);
      const doc = await tenantAdminApi.restoreSettings(saved.version, entry.id);
      adopt(doc);
      await loadHistory();
      showSuccess(t('policies.messages.restored', { version: doc.version }));
    } catch (err) {
      if (err.status === 409) {
        showError(t('policies.messages.conflict'));
        load();
      } else {
        showError(err.details?.length ? err.details.join(' ') : err.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async () => {
    try {
      setBusy(true);
      const data = await tenantAdminApi.exportOwnData();
      downloadJson(data, `tenant-export-${new Date().toISOString().slice(0, 10)}.json`);
      showSuccess(t('policies.data.exported'));
    } catch (err) {
      showError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center p-12" role="status" aria-label={t('loadingSettings')}>
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-blue-600" />
      </div>
    );
  }
  if (loadError) {
    return (
      <div className="p-6 max-w-3xl mx-auto">
        <div className="bg-red-50 border border-red-200 rounded-lg p-4 text-red-700">
          {loadError.forbidden ? t('policies.errors.adminOnly') : loadError.message}
        </div>
      </div>
    );
  }

  const tabs = [
    { id: 'policies', icon: Settings },
    { id: 'email', icon: Mail },
    { id: 'history', icon: History },
    { id: 'data', icon: Database },
  ];

  const renderField = (def) => {
    const key = def.key;
    const value = draft[key];
    const isDefault = resets.has(key) || (!saved.overridden.includes(key) && same(value, def.default));
    const changed = changedKeys.includes(key);
    let control;
    if (def.kind === 'bool') {
      control = <Switch checked={Boolean(value)} disabled={readOnly} onChange={(v) => setValue(key, v)} label={label(key)} />;
    } else if (def.kind === 'int') {
      control = (
        <div className="flex items-center gap-2 max-w-xs">
          <input
            type="number"
            className={inputClass}
            aria-label={label(key)}
            disabled={readOnly}
            min={def.min}
            max={def.max}
            value={value ?? ''}
            onChange={(e) => setValue(key, e.target.value === '' ? '' : Number(e.target.value))}
          />
          {def.unit && <span className="text-sm text-gray-500 whitespace-nowrap">{t(`policies.unitNames.${def.unit}`)}</span>}
        </div>
      );
    } else if (def.kind === 'cidr_list') {
      control = <IpRangesEditor value={value || []} disabled={readOnly} clientIp={saved.client_ip} onChange={(v) => setValue(key, v)} t={t} />;
    }
    return (
      <div key={key} className="py-4 first:pt-0 last:pb-0">
        <div className={def.kind === 'bool' ? 'flex items-start justify-between gap-6' : 'space-y-2'}>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-gray-900">{label(key)}</span>
              {changed && <span className="h-2 w-2 rounded-full bg-blue-600" title={t('policies.unsaved')} />}
            </div>
            <p className="text-sm text-gray-500 mt-0.5">{t(`policies.fields.${fieldKey(key)}.help`)}</p>
          </div>
          {control}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-gray-500">
          <span>{t(`policies.appliesTo.${def.applies_to}`)}</span>
          <span>{t('policies.defaultIs', { value: formatValue(key, def.default) })}</span>
          {!isDefault && !readOnly && (
            <button type="button" onClick={() => resetToDefault(def)} className="text-blue-600 hover:text-blue-800 font-medium">
              {t('policies.resetToDefault')}
            </button>
          )}
        </div>
      </div>
    );
  };

  const mfaOptions = ['off', 'admins', 'all'];
  const mfaRank = (p) => mfaOptions.indexOf(p);

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6">
      <div className="flex items-center space-x-4">
        <div className="p-3 bg-blue-100 rounded-lg">
          <Settings className="h-8 w-8 text-blue-600" />
        </div>
        <div>
          <h1 className="text-2xl font-bold text-gray-900">{t('title')}</h1>
          <p className="text-gray-600">
            {t('policies.versionLine', { version: saved.version, date: new Date(saved.updated_at).toLocaleString() })}
          </p>
        </div>
      </div>

      <StatusBanner lifecycle={lifecycle} t={t} />

      <div className="border-b border-gray-200">
        <nav className="-mb-px flex space-x-8" role="tablist">
          {tabs.map(({ id, icon: Icon }) => (
            <button
              key={id}
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`py-3 px-1 border-b-2 font-medium text-sm inline-flex items-center gap-2 ${
                tab === id ? 'border-blue-600 text-blue-600' : 'border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300'
              }`}
            >
              <Icon className="h-4 w-4" />
              {t(`policies.tabs.${id}`)}
            </button>
          ))}
        </nav>
      </div>

      {tab === 'policies' && (
        <div className="space-y-6">
          {GROUPS.map(({ id, icon: Icon }) => {
            const groupDefs = defs.filter((d) => d.group === id);
            if (!groupDefs.length && id !== 'authentication') return null;
            return (
              <section key={id} className="bg-white rounded-lg border border-gray-200">
                <header className="flex items-center gap-3 border-b border-gray-200 px-6 py-4">
                  <Icon className="h-5 w-5 text-gray-500" />
                  <div>
                    <h2 className="text-base font-semibold text-gray-900">{t(`policies.groups.${id}.title`)}</h2>
                    <p className="text-sm text-gray-500">{t(`policies.groups.${id}.description`)}</p>
                  </div>
                </header>
                <div className="divide-y divide-gray-100 px-6 py-4">
                  {groupDefs.map(renderField)}
                  {id === 'authentication' && mfa && (
                    <div className="py-4 last:pb-0">
                      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
                        <div>
                          <span className="text-sm font-medium text-gray-900">{t('policies.mfa.label')}</span>
                          <p className="text-sm text-gray-500 mt-0.5">{t('policies.mfa.help')}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          <select
                            className={`${inputClass} w-56`}
                            aria-label={t('policies.mfa.label')}
                            value={mfaChoice}
                            disabled={readOnly}
                            onChange={(e) => setMfaChoice(e.target.value)}
                          >
                            {mfaOptions.map((o) => (
                              <option key={o} value={o} disabled={mfa.minimum && mfaRank(o) < mfaRank(mfa.minimum)}>
                                {t(`policies.mfa.options.${o}`)}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            onClick={handleMfa}
                            disabled={readOnly || busy || mfaChoice === (mfa.policy || mfa.effective)}
                            className="px-3 py-2 border border-gray-300 rounded-lg text-sm text-gray-700 hover:bg-gray-50 disabled:opacity-50"
                          >
                            {t('policies.mfa.apply')}
                          </button>
                        </div>
                      </div>
                      <p className="mt-2 text-xs text-gray-500">
                        {t('policies.mfa.inForce', { policy: t(`policies.mfa.options.${mfa.effective || 'off'}`) })}
                        {mfa.minimum && mfa.minimum !== 'off' ? ` · ${t('policies.mfa.minimum', { policy: t(`policies.mfa.options.${mfa.minimum}`) })}` : ''}
                      </p>
                    </div>
                  )}
                </div>
              </section>
            );
          })}

          {problems.length > 0 && (
            <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-700">
              <p className="font-medium mb-1">{t('policies.errors.invalid')}</p>
              <ul className="list-disc pl-5">
                {problems.map((p, i) => (
                  <li key={i}>{typeof p === 'string' ? p : JSON.stringify(p)}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="sticky bottom-0 bg-white rounded-lg border border-gray-200 p-4 flex flex-col sm:flex-row sm:items-center gap-3 shadow-sm">
            <input
              className={`${inputClass} sm:flex-1`}
              placeholder={t('policies.reasonPlaceholder')}
              aria-label={t('policies.reasonPlaceholder')}
              maxLength={500}
              value={reason}
              disabled={readOnly}
              onChange={(e) => setReason(e.target.value)}
            />
            <button
              type="button"
              onClick={() => adopt(saved)}
              disabled={!changedKeys.length}
              className="px-4 py-2 border border-gray-300 rounded-lg text-sm text-gray-700 hover:bg-gray-50 disabled:opacity-50 inline-flex items-center gap-2"
            >
              <RotateCcw className="h-4 w-4" /> {t('policies.discard')}
            </button>
            <button
              type="button"
              onClick={handleSave}
              disabled={!changedKeys.length || saving || readOnly}
              className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 disabled:opacity-50 transition-colors shadow-sm"
            >
              <Save className="h-4 w-4" /> {saving ? t('policies.saving') : t('policies.save', { count: changedKeys.length })}
            </button>
          </div>
        </div>
      )}

      {tab === 'email' && (
        <div className="bg-white rounded-lg border border-gray-200 p-6">
          <SMTPConfiguration tenantId={saved.tenant_id} />
        </div>
      )}

      {tab === 'history' && (
        <div className="bg-white rounded-lg border border-gray-200 overflow-hidden">
          {history.loaded && history.entries.length === 0 ? (
            <p className="p-6 text-sm text-gray-500">{t('policies.history.empty')}</p>
          ) : (
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  {['when', 'who', 'changes', 'reason'].map((h) => (
                    <th key={h} className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      {t(`policies.history.${h}`)}
                    </th>
                  ))}
                  <th className="px-6 py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {history.entries.map((h) => (
                  <tr key={h.id} className="align-top hover:bg-gray-50">
                    <td className="px-6 py-3 text-sm text-gray-900 whitespace-nowrap">
                      {new Date(h.created_at).toLocaleString()}
                      <div className="text-xs text-gray-500">
                        {t(`policies.history.types.${h.change_type}`, { defaultValue: h.change_type })}
                        {h.version ? ` · v${h.version}` : ''}
                      </div>
                    </td>
                    <td className="px-6 py-3 text-sm text-gray-700">{h.changed_by_name || '—'}</td>
                    <td className="px-6 py-3 text-sm text-gray-700">
                      <ul className="space-y-1">
                        {(h.changes || []).map((c) =>
                          c.key.startsWith('legacy.') ? (
                            <li key={c.key} className="text-gray-500">
                              {t('policies.history.legacySection', { section: c.key.slice('legacy.'.length) })}
                            </li>
                          ) : (
                            <li key={c.key}>
                              <span className="font-medium">{label(c.key)}</span>: {formatValue(c.key, c.old)} → {formatValue(c.key, c.new)}
                            </li>
                          )
                        )}
                      </ul>
                    </td>
                    <td className="px-6 py-3 text-sm text-gray-600">{h.reason || '—'}</td>
                    <td className="px-6 py-3 text-right">
                      {h.restorable && (
                        <button
                          type="button"
                          onClick={() => handleRestore(h)}
                          disabled={busy || readOnly}
                          className="text-blue-600 hover:text-blue-900 text-sm font-medium disabled:opacity-40"
                        >
                          {t('policies.history.restore')}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {history.nextBefore && (
            <div className="border-t border-gray-200 p-4 text-center">
              <button
                type="button"
                onClick={() => loadHistory(history.nextBefore)}
                className="text-sm font-medium text-blue-600 hover:text-blue-800"
              >
                {t('policies.history.more')}
              </button>
            </div>
          )}
        </div>
      )}

      {tab === 'data' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="bg-white rounded-lg border border-gray-200 p-6 space-y-3">
            <div className="flex items-center gap-2">
              {lifecycle?.status === 'active' ? (
                <CheckCircle2 className="h-5 w-5 text-green-600" />
              ) : (
                <Clock className="h-5 w-5 text-yellow-600" />
              )}
              <h2 className="text-lg font-semibold text-gray-900">{t('policies.data.statusTitle')}</h2>
            </div>
            <p className="text-sm text-gray-700">
              {t('policies.data.currentState', {
                state: t(`policies.data.states.${lifecycle?.status || 'unknown'}`, { defaultValue: lifecycle?.status || '—' }),
              })}
            </p>
            <p className="text-sm text-gray-500">{t('policies.data.statusHelp')}</p>
          </div>
          <div className="bg-white rounded-lg border border-gray-200 p-6 space-y-3">
            <h2 className="text-lg font-semibold text-gray-900">{t('policies.data.exportTitle')}</h2>
            <p className="text-sm text-gray-500">{t('policies.data.exportHelp')}</p>
            <button
              type="button"
              onClick={handleExport}
              disabled={busy}
              className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg text-sm font-medium inline-flex items-center gap-2 disabled:opacity-50 transition-colors shadow-sm"
            >
              <Download className="h-4 w-4" /> {busy ? t('policies.data.preparing') : t('policies.data.export')}
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export default TenantSettings;
