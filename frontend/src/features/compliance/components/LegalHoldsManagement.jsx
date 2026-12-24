import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Building2, Check, Clock, FolderGit2, Gavel, Lock, Package, Plus, RefreshCw, Search, ShieldCheck, Unlock, X,
} from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useAuth } from '../../../context/AuthContext';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';
import artifactAPI from '../../../services/api/artifactAPI';
import { Drawer, button, danger, input, primary, sectionTitle, when } from '../../lifecycles/components/ui';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../../features/access/screenAccess';

// Legal holds preserve content under legal investigation. A hold protects
// its scope the moment it is placed: nothing in it can be deleted or have its
// content replaced. It ends only when one person asks for the release and a
// different person confirms it.

export const SCOPES = {
  tenant: { label: 'Whole organization', icon: Building2, help: 'Every artifact, including ones uploaded later.' },
  repository: { label: 'Repository', icon: FolderGit2, help: 'Every artifact in one repository, including ones uploaded later.' },
  artifact: { label: 'Specific artifacts', icon: Package, help: 'Only the versions you pick. Their checksums are recorded.' },
};

const STATUS_STYLES = {
  active: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200',
  releasing: 'bg-purple-100 text-purple-800 dark:bg-purple-900/40 dark:text-purple-200',
  released: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
  rejected: 'bg-gray-100 text-gray-500 dark:bg-gray-700 dark:text-gray-400',
  expired: 'bg-gray-100 text-gray-500 dark:bg-gray-700 dark:text-gray-400',
};

// holdState is what the list shows: an active hold with a release asked
// for is "releasing", still in force.
export function holdState(hold) {
  if (hold.status === 'active' && hold.release_request) return 'releasing';
  return hold.status;
}

const STATE_LABELS = { active: 'In force', releasing: 'Release requested', released: 'Released', rejected: 'Rejected', expired: 'Expired' };

export function scopeSummary(hold) {
  if (hold.scope_type === 'tenant') return 'Whole organization';
  if (hold.scope_type === 'repository') return hold.repository_name ? `Repository ${hold.repository_name}` : 'One repository';
  const n = hold.artifact_ids?.length || 0;
  return `${n} artifact${n === 1 ? '' : 's'}`;
}

export function reviewOverdue(hold, now = Date.now()) {
  return hold.status === 'active' && hold.review_date && new Date(hold.review_date).getTime() < now;
}

// A review date is a calendar day, kept as that day's midnight in UTC so that
// it reads the same in every time zone. Earlier ones were saved as midnight
// where they were picked; that day is still the one to show there.
export const reviewDateValue = (day) => `${day}T00:00:00Z`;
export function reviewDay(value) {
  if (!value) return '';
  const d = new Date(value);
  if (d.getTime() % 86400000 === 0) return d.toISOString().slice(0, 10);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-');
}
const showDay = (value) => new Date(reviewDateValue(reviewDay(value))).toLocaleDateString(undefined, { timeZone: 'UTC' });

const AUDIT_LABELS = {
  created: 'Hold placed',
  activated: 'In force',
  modified: 'Edited',
  release_requested: 'Release requested',
  release_cancelled: 'Release request withdrawn',
  released: 'Released',
  approved: 'Approved (earlier workflow)',
  rejected: 'Rejected',
  expired: 'Expired',
};

function StateBadge({ hold }) {
  const state = holdState(hold);
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[state] || STATUS_STYLES.expired}`}>
      {(state === 'active' || state === 'releasing') && <Lock className="h-3 w-3" aria-hidden="true" />}
      {STATE_LABELS[state] || state}
    </span>
  );
}

const FILTERS = [
  { id: 'active', label: 'In force' },
  { id: 'released', label: 'Released' },
  { id: '', label: 'All' },
];

const LegalHoldsManagement = () => {
  // Changing compliance records: security admins and admins (auditors read)
  const { can } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_SECURITY);
  const { showSuccess, showError } = useToast();
  const { user } = useAuth();
  const [holds, setHolds] = useState([]);
  const [state, setState] = useState({ loading: true, error: '' });
  const [filter, setFilter] = useState('active');
  const [placing, setPlacing] = useState(false);
  const [openId, setOpenId] = useState(null);

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }));
    try {
      const data = await complianceAPI.getLegalHolds(filter ? { status: filter } : {});
      setHolds(data.legal_holds || []);
      setState({ loading: false, error: '' });
    } catch (err) {
      setHolds([]);
      setState({
        loading: false,
        error: err.status === 403 ? 'Only auditors, security administrators and administrators can see legal holds.' : err.message,
      });
    }
  }, [filter]);

  useEffect(() => { load(); }, [load]);

  const inForce = useMemo(() => holds.filter((h) => h.status === 'active'), [holds]);
  const awaitingMe = inForce.filter((h) => h.release_request && h.release_request.by?.id !== user?.id);

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold text-gray-900 dark:text-white">
            <Gavel className="h-6 w-6 text-amber-600" aria-hidden="true" /> Legal holds
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-gray-600 dark:text-gray-400">
            Preserve content under legal investigation. While a hold is in force, nothing in its scope can be deleted or
            overwritten, by anyone or any process. Releasing a hold takes two people.
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" className={button} onClick={load} aria-label="Refresh">
            <RefreshCw className={`h-4 w-4 ${state.loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          </button>
          {canManage && <button type="button" className={primary} onClick={() => setPlacing(true)}>
            <Plus className="h-4 w-4" aria-hidden="true" /> Place a hold
          </button>}
        </div>
      </header>

      {awaitingMe.length > 0 && (
        <div role="status" className="flex items-center gap-3 rounded-lg border border-purple-200 bg-purple-50 px-4 py-3 text-sm text-purple-900 dark:border-purple-800 dark:bg-purple-900/20 dark:text-purple-100">
          <Unlock className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="flex-1">
            {awaitingMe.length === 1 ? 'A release is' : `${awaitingMe.length} releases are`} waiting for a second person to confirm.
          </span>
          <button type="button" className={button} onClick={() => setOpenId(awaitingMe[0].hold_id)}>Review</button>
        </div>
      )}

      <div className="flex items-center gap-1 border-b border-gray-200 dark:border-gray-700" role="tablist" aria-label="Filter holds">
        {FILTERS.map((f) => (
          <button key={f.id || 'all'} type="button" role="tab" aria-selected={filter === f.id} onClick={() => setFilter(f.id)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${filter === f.id
              ? 'border-blue-600 text-blue-700 dark:text-blue-300'
              : 'border-transparent text-gray-500 hover:text-gray-800 dark:text-gray-400 dark:hover:text-gray-200'}`}>
            {f.label}
          </button>
        ))}
      </div>

      {state.error ? (
        <p role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-900/20 dark:text-red-200">{state.error}</p>
      ) : state.loading && holds.length === 0 ? (
        <p className="px-1 py-8 text-center text-sm text-gray-500 dark:text-gray-400">Loading legal holds…</p>
      ) : holds.length === 0 ? (
        <div className="rounded-lg border border-dashed border-gray-300 px-6 py-12 text-center dark:border-gray-600">
          <ShieldCheck className="mx-auto h-8 w-8 text-gray-400" aria-hidden="true" />
          <p className="mt-2 text-sm font-medium text-gray-900 dark:text-white">
            {filter === 'active' ? 'No legal holds in force' : 'No legal holds'}
          </p>
          <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
            When counsel asks you to preserve evidence, place a hold on the organization, a repository or specific artifacts.
          </p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-gray-200 dark:border-gray-700">
          <table className="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-700" aria-label="Legal holds">
            <thead className="bg-gray-50 text-left text-xs font-semibold uppercase tracking-wide text-gray-500 dark:bg-gray-800 dark:text-gray-400">
              <tr>
                <th scope="col" className="px-4 py-2">Case</th>
                <th scope="col" className="px-4 py-2">Preserves</th>
                <th scope="col" className="px-4 py-2">Status</th>
                <th scope="col" className="px-4 py-2">Placed</th>
                <th scope="col" className="px-4 py-2">Review</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100 bg-white dark:divide-gray-700 dark:bg-gray-900">
              {holds.map((h) => {
                const Icon = SCOPES[h.scope_type]?.icon || Package;
                return (
                  <tr key={h.hold_id} className="cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800" onClick={() => setOpenId(h.hold_id)}>
                    <td className="px-4 py-3">
                      <button type="button" className="text-left font-medium text-gray-900 hover:underline dark:text-white"
                        onClick={(e) => { e.stopPropagation(); setOpenId(h.hold_id); }}>
                        {h.case_number}
                      </button>
                      <div className="text-xs text-gray-500 dark:text-gray-400">{h.case_name}</div>
                    </td>
                    <td className="px-4 py-3 text-gray-700 dark:text-gray-300">
                      <span className="inline-flex items-center gap-1.5"><Icon className="h-4 w-4 text-gray-400" aria-hidden="true" />{scopeSummary(h)}</span>
                      <div className="text-xs text-gray-500 dark:text-gray-400">{h.artifact_count} artifact{h.artifact_count === 1 ? '' : 's'} now</div>
                    </td>
                    <td className="px-4 py-3"><StateBadge hold={h} /></td>
                    <td className="px-4 py-3 text-gray-600 dark:text-gray-400">
                      {new Date(h.start_date || h.created_at).toLocaleDateString()}
                      {h.created_by?.name && <div className="text-xs">by {h.created_by.name}</div>}
                    </td>
                    <td className="px-4 py-3 text-gray-600 dark:text-gray-400">
                      {h.review_date ? (
                        <span className={reviewOverdue(h) ? 'font-medium text-amber-700 dark:text-amber-300' : ''}>
                          {showDay(h.review_date)}{reviewOverdue(h) && ' · due'}
                        </span>
                      ) : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {placing && (
        <PlaceHoldDrawer
          onClose={() => setPlacing(false)}
          onPlaced={(hold) => {
            setPlacing(false);
            showSuccess(`Legal hold ${hold.case_number} is in force`);
            setFilter('active');
            load();
            setOpenId(hold.hold_id);
          }}
        />
      )}
      {openId && (
        <HoldDrawer
          holdId={openId}
          me={user}
          onClose={() => setOpenId(null)}
          onChanged={(message) => { if (message) showSuccess(message); load(); }}
          onError={showError}
        />
      )}
    </div>
  );
};

// ---------------------------------------------------------------------------
// Placing a hold

const tomorrow = () => new Date(Date.now() + 86400000).toISOString().slice(0, 10);

export function PlaceHoldDrawer({ onClose, onPlaced }) {
  const [form, setForm] = useState({ case_number: '', case_name: '', legal_authority: '', reason: '', scope_type: 'repository', repository_id: '', review_date: '' });
  const [picked, setPicked] = useState([]);
  const [repositories, setRepositories] = useState([]);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  useEffect(() => {
    repositoryAPI.listRepositories()
      .then((d) => setRepositories(Array.isArray(d) ? d : d?.repositories || []))
      .catch(() => setRepositories([]));
  }, []);

  const missing = [];
  if (!form.case_number.trim()) missing.push('a case number');
  if (!form.case_name.trim()) missing.push('a case name');
  if (!form.reason.trim()) missing.push('what must be preserved and why');
  if (form.scope_type === 'repository' && !form.repository_id) missing.push('a repository');
  if (form.scope_type === 'artifact' && picked.length === 0) missing.push('at least one artifact');

  const submit = async (e) => {
    e.preventDefault();
    if (missing.length) return;
    setSaving(true);
    setError('');
    try {
      const body = {
        case_number: form.case_number.trim(),
        case_name: form.case_name.trim(),
        legal_authority: form.legal_authority.trim(),
        reason: form.reason.trim(),
        scope_type: form.scope_type,
      };
      if (form.scope_type === 'repository') body.repository_id = form.repository_id;
      if (form.scope_type === 'artifact') body.artifact_ids = picked.map((a) => a.id);
      if (form.review_date) body.review_date = reviewDateValue(form.review_date);
      const data = await complianceAPI.createLegalHold(body);
      onPlaced(data.legal_hold);
    } catch (err) {
      setError(err.message);
      setSaving(false);
    }
  };

  return (
    <Drawer title="Place a legal hold" subtitle="It takes effect as soon as you place it." onClose={onClose}
      footer={(
        <div className="flex items-center justify-between gap-3">
          <p className="text-xs text-gray-500 dark:text-gray-400">{missing.length ? `Still needed: ${missing.join(', ')}.` : 'Ready.'}</p>
          <div className="flex gap-2">
            <button type="button" className={button} onClick={onClose}>Cancel</button>
            <button type="submit" form="place-hold" className={primary} disabled={saving || missing.length > 0}>
              <Lock className="h-4 w-4" aria-hidden="true" /> {saving ? 'Placing…' : 'Place hold'}
            </button>
          </div>
        </div>
      )}>
      <form id="place-hold" onSubmit={submit} className="space-y-5">
        {error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{error}</p>}
        <fieldset className="space-y-3">
          <legend className={sectionTitle}>Case</legend>
          <label className="block text-sm text-gray-700 dark:text-gray-300">Case number
            <input className={`${input} mt-1`} value={form.case_number} onChange={set('case_number')} maxLength={100} placeholder="e.g. 2026-CV-0142" />
          </label>
          <label className="block text-sm text-gray-700 dark:text-gray-300">Case name
            <input className={`${input} mt-1`} value={form.case_name} onChange={set('case_name')} maxLength={500} />
          </label>
          <label className="block text-sm text-gray-700 dark:text-gray-300">Requested by <span className="text-gray-400">(optional)</span>
            <input className={`${input} mt-1`} value={form.legal_authority} onChange={set('legal_authority')} placeholder="Counsel, court or regulator" />
          </label>
          <label className="block text-sm text-gray-700 dark:text-gray-300">What must be preserved, and why
            <textarea className={`${input} mt-1`} rows={3} value={form.reason} onChange={set('reason')} />
          </label>
        </fieldset>

        <fieldset className="space-y-2">
          <legend className={sectionTitle}>Preserve</legend>
          {Object.entries(SCOPES).map(([id, s]) => {
            const Icon = s.icon;
            return (
              <label key={id} className={`flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2 ${form.scope_type === id
                ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20' : 'border-gray-200 dark:border-gray-700'}`}>
                <input type="radio" name="scope" value={id} checked={form.scope_type === id} onChange={set('scope_type')} className="mt-1" />
                <Icon className="mt-0.5 h-4 w-4 text-gray-500" aria-hidden="true" />
                <span>
                  <span className="block text-sm font-medium text-gray-900 dark:text-white">{s.label}</span>
                  <span className="block text-xs text-gray-500 dark:text-gray-400">{s.help}</span>
                </span>
              </label>
            );
          })}
          {form.scope_type === 'repository' && (
            <label className="block pt-1 text-sm text-gray-700 dark:text-gray-300">Repository
              <select className={`${input} mt-1`} value={form.repository_id} onChange={set('repository_id')}>
                <option value="">Choose a repository</option>
                {repositories.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </label>
          )}
          {form.scope_type === 'artifact' && <ArtifactPicker label="Artifacts to hold" picked={picked} onChange={setPicked} />}
          {form.scope_type === 'tenant' && (
            <p className="rounded-md bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-900/20 dark:text-amber-100">
              Nothing in the organization can be deleted while this hold is in force, and the organization itself cannot be deleted.
            </p>
          )}
        </fieldset>

        <label className="block text-sm text-gray-700 dark:text-gray-300">Review date <span className="text-gray-400">(optional)</span>
          <input type="date" className={`${input} mt-1`} min={tomorrow()} value={form.review_date} onChange={set('review_date')} />
          <span className="mt-1 block text-xs text-gray-500 dark:text-gray-400">A reminder to check whether the hold is still needed. The hold does not end on this date.</span>
        </label>
      </form>
    </Drawer>
  );
}

export function ArtifactPicker({ picked, onChange, label = 'Selected artifacts' }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    const q = query.trim();
    if (q.length < 2) { setResults([]); return undefined; }
    const t = setTimeout(() => {
      setSearching(true);
      artifactAPI.listArtifacts({ search: q, limit: 20 })
        .then((d) => setResults(d?.artifacts || []))
        .catch(() => setResults([]))
        .finally(() => setSearching(false));
    }, 250);
    return () => clearTimeout(t);
  }, [query]);

  const has = (a) => picked.some((p) => p.id === a.id);
  const toggle = (a) => onChange(has(a) ? picked.filter((p) => p.id !== a.id) : [...picked, a]);

  return (
    <div className="space-y-2 pt-1">
      <label className="relative block">
        <span className="sr-only">Search artifacts</span>
        <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-gray-400" aria-hidden="true" />
        <input className={`${input} pl-8`} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search artifacts by name" />
      </label>
      {picked.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label={label}>
          {picked.map((a) => (
            <li key={a.id} className="inline-flex max-w-full items-center gap-1 rounded-full bg-blue-100 px-2 py-0.5 text-xs text-blue-900 dark:bg-blue-900/40 dark:text-blue-100">
              <span className="truncate" title={`${a.name} ${a.version}`}>{a.name} {a.version}</span>
              <button type="button" onClick={() => toggle(a)} aria-label={`Remove ${a.name} ${a.version}`}><X className="h-3 w-3" aria-hidden="true" /></button>
            </li>
          ))}
        </ul>
      )}
      {searching && <p className="text-xs text-gray-500">Searching…</p>}
      {results.length > 0 && (
        <ul className="max-h-56 divide-y divide-gray-100 overflow-y-auto rounded-md border border-gray-200 dark:divide-gray-700 dark:border-gray-700" aria-label="Search results">
          {results.map((a) => (
            <li key={a.id}>
              <label className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-gray-50 dark:hover:bg-gray-700">
                <input type="checkbox" checked={has(a)} onChange={() => toggle(a)} />
                <span className="flex-1 truncate text-gray-900 dark:text-white">{a.name} <span className="text-gray-500">{a.version}</span></span>
                <span className="text-xs text-gray-400">{a.repository}</span>
              </label>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// One hold: what it preserves, its history, and the release

export function HoldDrawer({ holdId, me, onClose, onChanged, onError }) {
  // Changing compliance records: security admins and admins (auditors read)
  const { can } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_SECURITY);
  const [hold, setHold] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [releaseReason, setReleaseReason] = useState('');
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState('');
  const [reviewDate, setReviewDate] = useState('');

  const load = useCallback(() => {
    complianceAPI.getLegalHold(holdId)
      .then((d) => {
        setHold(d.legal_hold);
        setReviewDate(reviewDay(d.legal_hold?.review_date));
      })
      .catch((err) => setLoadError(err.message));
  }, [holdId]);
  useEffect(() => { load(); }, [load]);

  const run = async (action, message) => {
    setBusy(true);
    setActionError('');
    try {
      const d = await action();
      if (d?.legal_hold) setHold(d.legal_hold);
      setAsking(false);
      setReleaseReason('');
      onChanged(message);
    } catch (err) {
      setActionError(err.message);
      onError?.(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (!hold) {
    return (
      <Drawer title="Legal hold" onClose={onClose}>
        {loadError ? <p role="alert" className="text-sm text-red-700">{loadError}</p> : <p className="text-sm text-gray-500">Loading…</p>}
      </Drawer>
    );
  }

  const active = hold.status === 'active';
  const request = hold.release_request;
  const iAsked = request && request.by?.id === me?.id;
  const savedReview = reviewDay(hold.review_date);

  return (
    <Drawer wide title={hold.case_number} subtitle={hold.case_name} onClose={onClose}
      footer={canManage && active && !request && !asking ? (
        <div className="flex justify-end">
          <button type="button" className={button} onClick={() => setAsking(true)}>
            <Unlock className="h-4 w-4" aria-hidden="true" /> Ask to release
          </button>
        </div>
      ) : null}>
      <div className="flex flex-wrap items-center gap-3">
        <StateBadge hold={hold} />
        <span className="text-sm text-gray-600 dark:text-gray-400">
          {active ? 'Nothing in its scope can be deleted or overwritten.' : hold.release ? `Released ${when(hold.release.at)}.` : ''}
        </span>
      </div>

      {actionError && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{actionError}</p>}

      {active && request && (
        <section aria-label="Release request" className="space-y-3 rounded-lg border border-purple-200 bg-purple-50 p-4 dark:border-purple-800 dark:bg-purple-900/20">
          <p className="text-sm text-purple-950 dark:text-purple-100">
            <strong>{iAsked ? 'You' : request.by?.name || 'Someone'}</strong> asked to release this hold {when(request.at)}:
          </p>
          <blockquote className="border-l-2 border-purple-300 pl-3 text-sm italic text-purple-950 dark:text-purple-100">{request.reason}</blockquote>
          <p className="text-xs text-purple-900 dark:text-purple-200">
            The hold stays in force until a second person confirms. {iAsked && 'You cannot confirm your own request.'}
          </p>
          {canManage && (
          <div className="flex flex-wrap gap-2">
            {!iAsked && (
              <button type="button" className={danger} disabled={busy}
                onClick={() => run(() => complianceAPI.confirmLegalHoldRelease(hold.hold_id), `Legal hold ${hold.case_number} released`)}>
                <Check className="h-4 w-4" aria-hidden="true" /> Confirm release
              </button>
            )}
            <button type="button" className={button} disabled={busy}
              onClick={() => run(() => complianceAPI.cancelLegalHoldRelease(hold.hold_id), 'Release request withdrawn; the hold stays in force')}>
              Keep the hold
            </button>
          </div>
          )}
        </section>
      )}

      {canManage && active && asking && (
        <section aria-label="Ask to release" className="space-y-3 rounded-lg border border-gray-200 p-4 dark:border-gray-700">
          <label className="block text-sm text-gray-700 dark:text-gray-300">Why can the content be released?
            <textarea className={`${input} mt-1`} rows={3} value={releaseReason} onChange={(e) => setReleaseReason(e.target.value)}
              placeholder="e.g. Case settled; counsel confirmed preservation is no longer required." />
          </label>
          <p className="text-xs text-gray-500 dark:text-gray-400">Another administrator must confirm before the hold ends.</p>
          <div className="flex gap-2">
            <button type="button" className={primary} disabled={busy || !releaseReason.trim()}
              onClick={() => run(() => complianceAPI.requestLegalHoldRelease(hold.hold_id, releaseReason.trim()), 'Release requested; waiting for a second person')}>
              Ask to release
            </button>
            <button type="button" className={button} onClick={() => setAsking(false)}>Cancel</button>
          </div>
        </section>
      )}

      <section className="space-y-2">
        <h3 className={sectionTitle}>Case</h3>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
          <Fact label="Reason">{hold.reason}</Fact>
          {hold.legal_authority && <Fact label="Requested by">{hold.legal_authority}</Fact>}
          <Fact label="Placed">{when(hold.start_date || hold.created_at)}{hold.created_by?.name && ` by ${hold.created_by.name}`}</Fact>
          {hold.release && <Fact label="Released">{when(hold.release.at)} by {hold.release.by?.name}: {hold.release.reason}</Fact>}
        </dl>
      </section>

      <section className="space-y-2">
        <h3 className={sectionTitle}>Preserves</h3>
        <p className="text-sm text-gray-800 dark:text-gray-200">
          {scopeSummary(hold)} · {hold.artifact_count} artifact{hold.artifact_count === 1 ? '' : 's'} now
          {hold.scope_type !== 'artifact' && active && ', and any uploaded while the hold is in force'}
        </p>
        {hold.artifacts?.length > 0 && (
          <table className="min-w-full text-sm" aria-label="Preserved artifacts">
            <thead className="text-left text-xs text-gray-500"><tr><th className="py-1 pr-3">Artifact</th><th className="py-1 pr-3">Version</th><th className="py-1">Checksum when held</th></tr></thead>
            <tbody>
              {hold.artifacts.map((a) => (
                <tr key={a.artifact_id} className="border-t border-gray-100 dark:border-gray-700">
                  <td className="break-all py-1 pr-3 text-gray-900 dark:text-white">{a.name}</td>
                  <td className="break-all py-1 pr-3 text-gray-700 dark:text-gray-300">{a.version}</td>
                  <td className="py-1 font-mono text-xs text-gray-500" title={a.checksum}>{a.checksum ? `${a.checksum.slice(0, 23)}…` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {active && canManage && (
        <section className="space-y-2">
          <h3 className={sectionTitle}>Review date</h3>
          <div className="flex flex-wrap items-center gap-2">
            <input type="date" aria-label="Review date" className={`${input} w-auto`} min={tomorrow()} value={reviewDate} onChange={(e) => setReviewDate(e.target.value)} />
            <button type="button" className={button} disabled={busy || reviewDate === savedReview || (!reviewDate && !savedReview)}
              onClick={() => run(() => complianceAPI.updateLegalHold(hold.hold_id, reviewDate
                ? { review_date: reviewDateValue(reviewDate) }
                : { clear_review_date: true }), 'Review date saved')}>
              Save
            </button>
            {reviewOverdue(hold) && <span className="inline-flex items-center gap-1 text-xs text-amber-700"><Clock className="h-3 w-3" aria-hidden="true" />Review is due</span>}
          </div>
          <p className="text-xs text-gray-500 dark:text-gray-400">A reminder only; the hold does not end on this date.</p>
        </section>
      )}

      <section className="space-y-2">
        <h3 className={sectionTitle}>History</h3>
        <ol className="space-y-2 border-l border-gray-200 pl-4 dark:border-gray-700" aria-label="Hold history">
          {(hold.audit || []).map((e, i) => (
            <li key={`${e.action}-${e.at}-${i}`} className="text-sm">
              <span className="font-medium text-gray-900 dark:text-white">{AUDIT_LABELS[e.action] || e.action}</span>
              <span className="text-gray-500 dark:text-gray-400"> · {e.actor} · {when(e.at)}</span>
              {e.details?.release_reason && <div className="text-xs text-gray-600 dark:text-gray-400">“{e.details.release_reason}”</div>}
            </li>
          ))}
        </ol>
      </section>
    </Drawer>
  );
}

function Fact({ label, children }) {
  return (
    <div>
      <dt className="text-xs text-gray-500 dark:text-gray-400">{label}</dt>
      <dd className="text-gray-900 dark:text-gray-100">{children}</dd>
    </div>
  );
}

export default LegalHoldsManagement;
