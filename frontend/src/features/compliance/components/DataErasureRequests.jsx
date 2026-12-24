import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle, CalendarClock, Check, Download, Eraser, FileCheck2, FolderGit2, Package, Plus, RefreshCw, Search, UserX, X,
} from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useAuth } from '../../../context/AuthContext';
import complianceAPI from '../../../services/api/complianceAPI';
import repositoryAPI from '../../../services/api/repositoryAPI';
import { Drawer, button, danger, input, primary, sectionTitle, when } from '../../lifecycles/components/ui';
import { ArtifactPicker } from './LegalHoldsManagement';
import { humanBytes } from './DataRetentionPolicies';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../../features/access/screenAccess';

// Erasure requests (GDPR Art. 17, CCPA): someone records what must be
// erased and why; a different person approves; it runs now or at a set time.
// The answer is due a month after the request (Art. 12(3)), extendable once,
// with a reason, to three months. A completed erasure gets a signed
// certificate; the request's own audit trail is kept.

export const REQUEST_TYPES = {
  gdpr_right_to_erasure: 'GDPR right to erasure (Art. 17)',
  ccpa_deletion: 'CCPA deletion request',
  legal_requirement: 'Legal requirement',
  manual: 'Other',
};

export const SCOPES = {
  user: { label: 'A person\'s account', icon: UserX, help: 'Anonymises the account and removes their sessions, keys, MFA, notifications and settings.' },
  repository: { label: 'A repository', icon: FolderGit2, help: 'Every artifact in one repository.' },
  artifact: { label: 'Specific artifacts', icon: Package, help: 'Only the versions you pick.' },
};

const STATUS = {
  requires_approval: ['Awaiting approval', 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200'],
  pending_evaluation: ['Awaiting approval', 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200'],
  evaluating: ['Awaiting approval', 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-200'],
  approved: ['Approved', 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200'],
  scheduled: ['Scheduled', 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200'],
  executing: ['Running', 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-200'],
  completed: ['Erased', 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-200'],
  failed: ['Failed', 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-200'],
  rejected: ['Rejected', 'bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-300'],
  cancelled: ['Cancelled', 'bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-300'],
};

const AUDIT_LABELS = {
  request_created: 'Request recorded',
  legal_hold_checked: 'Checked for legal holds',
  approved: 'Approved',
  rejected: 'Rejected',
  cancelled: 'Cancelled',
  scheduled: 'Scheduled',
  deadline_extended: 'Deadline extended',
  execution_started: 'Erasure started',
  execution_completed: 'Erasure completed',
  execution_failed: 'Erasure failed',
  artifact_deleted: 'Artifact erased',
  content_purged: 'Stored content removed',
  personal_data_erased: 'Personal data erased',
  certificate_issued: 'Certificate issued',
};

const SOURCES = { admin: 'Staff', user_portal: 'Self-service portal', api: 'API' };

const OPEN = ['requires_approval', 'pending_evaluation', 'evaluating', 'approved', 'scheduled', 'executing', 'failed'];
const awaitingApproval = (r) => ['requires_approval', 'pending_evaluation', 'evaluating'].includes(r.status);

export function StatusBadge({ status }) {
  const [label, cls] = STATUS[status] || [status, STATUS.cancelled[1]];
  return <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${cls}`}>{label}</span>;
}

// deadline describes how long is left to answer a request.
export function deadline(req, now = Date.now()) {
  if (!req.due_at || !OPEN.includes(req.status)) return null;
  const days = Math.ceil((new Date(req.due_at).getTime() - now) / 86400000);
  if (days < 0) return { text: `${-days} day${days === -1 ? '' : 's'} overdue`, tone: 'text-red-700 dark:text-red-300', overdue: true };
  if (days <= 7) return { text: `Due in ${days} day${days === 1 ? '' : 's'}`, tone: 'text-amber-700 dark:text-amber-300' };
  return { text: `Due ${new Date(req.due_at).toLocaleDateString()}`, tone: 'text-gray-500' };
}

export function subjectOf(req) {
  return req.data_subject_name || req.data_subject_email || req.data_subject_id || req.user_name || 'Subject details erased';
}

export function scopeOf(req) {
  if (req.scope_type === 'user') return `Account ${req.user_name || ''}${req.include_uploads ? ' and their uploads' : ''}`.trim();
  if (req.scope_type === 'repository') return `Repository ${req.repository_name || ''}`.trim();
  const n = req.artifact_ids?.length || 0;
  return `${n} artifact${n === 1 ? '' : 's'}`;
}

const FILTERS = [
  { id: 'open', label: 'Open' },
  { id: 'completed', label: 'Erased' },
  { id: '', label: 'All' },
];

const DataErasureRequests = () => {
  // Changing compliance records: security admins and admins (auditors read)
  const { can } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_SECURITY);
  const { showSuccess, showError } = useToast();
  const { user } = useAuth();
  const [requests, setRequests] = useState([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState('open');
  const [state, setState] = useState({ loading: true, error: '' });
  const [creating, setCreating] = useState(false);
  const [openId, setOpenId] = useState(null);

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }));
    try {
      const data = await complianceAPI.getErasureRequests({ status: filter, limit: 100 });
      setRequests(data.requests || []);
      setTotal(data.total || 0);
      setState({ loading: false, error: '' });
    } catch (err) {
      setRequests([]);
      setState({
        loading: false,
        error: err.status === 403 ? 'Only auditors, security administrators and administrators can see erasure requests.' : err.message,
      });
    }
  }, [filter]);
  useEffect(() => { load(); }, [load]);

  const toApprove = requests.filter((r) => awaitingApproval(r) && r.created_by?.id !== user?.id);
  const overdue = requests.filter((r) => deadline(r)?.overdue);

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold text-gray-900 dark:text-white">
            <Eraser className="h-6 w-6 text-red-600" aria-hidden="true" /> Data erasure requests
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-gray-600 dark:text-gray-400">
            Right-to-erasure requests (GDPR Art. 17, CCPA). One person records the request; a different person approves it.
            Answer within a month. Each erasure gets a signed certificate, and its audit trail is kept.
          </p>
        </div>
        <div className="flex gap-2">
          <button type="button" className={button} onClick={load} aria-label="Refresh">
            <RefreshCw className={`h-4 w-4 ${state.loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          </button>
          {canManage && <button type="button" className={primary} onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" aria-hidden="true" /> New request
          </button>}
        </div>
      </header>

      {(toApprove.length > 0 || overdue.length > 0) && (
        <div role="status" className="space-y-1 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-900/20 dark:text-amber-100">
          {overdue.length > 0 && <p className="flex items-center gap-2"><AlertTriangle className="h-4 w-4" aria-hidden="true" /> {overdue.length} request{overdue.length === 1 ? ' is' : 's are'} past the deadline.</p>}
          {toApprove.length > 0 && (
            <p className="flex items-center gap-2">
              <Check className="h-4 w-4" aria-hidden="true" />
              <span className="flex-1">{toApprove.length} request{toApprove.length === 1 ? ' is' : 's are'} waiting for your approval.</span>
              <button type="button" className={button} onClick={() => setOpenId(toApprove[0].request_id)}>Review</button>
            </p>
          )}
        </div>
      )}

      <div className="flex items-center gap-1 border-b border-gray-200 dark:border-gray-700" role="tablist" aria-label="Filter requests">
        {FILTERS.map((f) => (
          <button key={f.id || 'all'} type="button" role="tab" aria-selected={filter === f.id} onClick={() => setFilter(f.id)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${filter === f.id ? 'border-blue-600 text-blue-700 dark:text-blue-300' : 'border-transparent text-gray-500 hover:text-gray-700'}`}>
            {f.label}
          </button>
        ))}
        <span className="ml-auto text-xs text-gray-500">{total} request{total === 1 ? '' : 's'}</span>
      </div>

      {state.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{state.error}</p>}

      {!state.loading && !state.error && requests.length === 0 && (
        <p className="py-10 text-center text-sm text-gray-500">{filter === 'open' ? 'No open erasure requests.' : 'No erasure requests.'}</p>
      )}

      {requests.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-gray-200 dark:border-gray-700">
          <table className="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-700">
            <thead className="bg-gray-50 text-left text-xs text-gray-500 dark:bg-gray-800 dark:text-gray-400">
              <tr><th className="px-3 py-2">Data subject</th><th className="px-3 py-2">Erases</th><th className="px-3 py-2">Type</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Deadline</th><th className="px-3 py-2">Requested</th></tr>
            </thead>
            <tbody className="divide-y divide-gray-100 bg-white dark:divide-gray-700 dark:bg-gray-900">
              {requests.map((r) => {
                const d = deadline(r);
                return (
                  <tr key={r.request_id} className="cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800" onClick={() => setOpenId(r.request_id)}>
                    <td className="px-3 py-2">
                      <button type="button" className="text-left font-medium text-gray-900 hover:underline dark:text-white" onClick={(e) => { e.stopPropagation(); setOpenId(r.request_id); }}>
                        {subjectOf(r)}
                      </button>
                      {r.priority !== 'normal' && <span className="ml-2 text-xs uppercase text-red-600">{r.priority}</span>}
                    </td>
                    <td className="px-3 py-2 text-gray-600 dark:text-gray-300">{scopeOf(r)}</td>
                    <td className="px-3 py-2 text-gray-600 dark:text-gray-300">{REQUEST_TYPES[r.request_type] || r.request_type}</td>
                    <td className="px-3 py-2"><StatusBadge status={r.status} /></td>
                    <td className={`whitespace-nowrap px-3 py-2 text-xs ${d?.tone || 'text-gray-400'}`}>{d?.text || (r.executed_at ? `Erased ${new Date(r.executed_at).toLocaleDateString()}` : '')}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-gray-500">{new Date(r.created_at).toLocaleDateString()} by {r.created_by?.name || 'unknown'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {creating && (
        <CreateErasureDrawer onClose={() => setCreating(false)}
          onCreated={(id) => { setCreating(false); showSuccess('Erasure request recorded. A different person must approve it.'); load(); setOpenId(id); }} />
      )}
      {openId && (
        <ErasureDrawer requestId={openId} me={user} onClose={() => setOpenId(null)}
          onChanged={(msg) => { showSuccess(msg); load(); }} onError={showError} />
      )}
    </div>
  );
};

export function CreateErasureDrawer({ onClose, onCreated }) {
  const [form, setForm] = useState({
    request_type: 'gdpr_right_to_erasure', data_subject_name: '', data_subject_email: '', data_subject_id: '',
    scope_type: 'user', repository_id: '', include_uploads: false, reason: '', request_source: 'admin', priority: 'normal',
  });
  const [person, setPerson] = useState(null);
  const [picked, setPicked] = useState([]);
  const [repositories, setRepositories] = useState([]);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value }));

  useEffect(() => {
    repositoryAPI.listRepositories()
      .then((d) => setRepositories(Array.isArray(d) ? d : d?.repositories || []))
      .catch(() => setRepositories([]));
  }, []);

  const missing = [];
  if (form.scope_type === 'user' && !person) missing.push('the person');
  if (form.scope_type !== 'user' && !form.data_subject_email.trim() && !form.data_subject_id.trim()) missing.push('the data subject\'s email or identifier');
  if (form.scope_type === 'repository' && !form.repository_id) missing.push('a repository');
  if (form.scope_type === 'artifact' && picked.length === 0) missing.push('at least one artifact');
  if (!form.reason.trim()) missing.push('why it must be erased');

  const submit = async (e) => {
    e.preventDefault();
    if (missing.length) return;
    setSaving(true);
    setError('');
    try {
      const body = {
        request_type: form.request_type, scope_type: form.scope_type, reason: form.reason.trim(),
        request_source: form.request_source, priority: form.priority,
        data_subject_name: form.data_subject_name.trim(), data_subject_email: form.data_subject_email.trim(), data_subject_id: form.data_subject_id.trim(),
      };
      if (form.scope_type === 'user') {
        body.user_id = person.id;
        body.include_uploads = form.include_uploads;
        body.data_subject_name = body.data_subject_name || personName(person);
        body.data_subject_email = body.data_subject_email || person.email;
      }
      if (form.scope_type === 'repository') body.repository_id = form.repository_id;
      if (form.scope_type === 'artifact') body.artifact_ids = picked.map((a) => a.id);
      const data = await complianceAPI.createErasureRequest(body);
      onCreated(data.request?.request_id || data.request_id);
    } catch (err) {
      setError(err.status === 403 ? 'Only security administrators can record erasure requests.' : err.message);
      setSaving(false);
    }
  };

  return (
    <Drawer title="New erasure request" subtitle="A different person approves it before anything is erased." onClose={onClose}
      footer={(
        <div className="flex items-center justify-end gap-2">
          {missing.length > 0 && <span className="mr-auto text-xs text-gray-500">Needs {missing.join(', ')}</span>}
          <button type="button" className={button} onClick={onClose}>Cancel</button>
          <button type="submit" form="erasure-request" className={primary} disabled={saving || missing.length > 0}>{saving ? 'Saving…' : 'Record request'}</button>
        </div>
      )}>
      <form id="erasure-request" onSubmit={submit} className="space-y-5">
        <div className="grid grid-cols-2 gap-3">
          <label className="block text-sm">
            <span className="font-medium text-gray-700 dark:text-gray-300">Type</span>
            <select className={`${input} mt-1`} value={form.request_type} onChange={set('request_type')}>
              {Object.entries(REQUEST_TYPES).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            </select>
          </label>
          <label className="block text-sm">
            <span className="font-medium text-gray-700 dark:text-gray-300">Received by</span>
            <select className={`${input} mt-1`} value={form.request_source} onChange={set('request_source')}>
              <option value="admin">Staff (email, letter, ticket)</option>
              <option value="user_portal">Self-service portal</option>
              <option value="api">API</option>
            </select>
          </label>
        </div>

        <fieldset className="space-y-2">
          <legend className={sectionTitle}>What to erase</legend>
          {Object.entries(SCOPES).map(([id, s]) => {
            const Icon = s.icon;
            return (
              <label key={id} className={`flex cursor-pointer gap-3 rounded-md border p-3 text-sm ${form.scope_type === id ? 'border-blue-500 bg-blue-50 dark:bg-blue-900/20' : 'border-gray-300 dark:border-gray-600'}`}>
                <input type="radio" name="scope_type" value={id} checked={form.scope_type === id} onChange={set('scope_type')} className="sr-only" />
                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" aria-hidden="true" />
                <span><span className="font-medium text-gray-900 dark:text-white">{s.label}</span><span className="block text-xs text-gray-500">{s.help}</span></span>
              </label>
            );
          })}
          {form.scope_type === 'user' && (
            <>
              <UserPicker value={person} onChange={setPerson} />
              <label className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                <input type="checkbox" checked={form.include_uploads} onChange={set('include_uploads')} /> Also erase the artifacts they uploaded
              </label>
            </>
          )}
          {form.scope_type === 'repository' && (
            <select aria-label="Repository" className={input} value={form.repository_id} onChange={set('repository_id')}>
              <option value="">Choose a repository</option>
              {repositories.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
          )}
          {form.scope_type === 'artifact' && <ArtifactPicker picked={picked} onChange={setPicked} />}
        </fieldset>

        <fieldset className="space-y-2">
          <legend className={sectionTitle}>Data subject</legend>
          <input aria-label="Name" className={input} value={form.data_subject_name} onChange={set('data_subject_name')} placeholder="Name" />
          <input aria-label="Email" type="email" className={input} value={form.data_subject_email} onChange={set('data_subject_email')} placeholder="Email" />
          <input aria-label="Reference" className={input} value={form.data_subject_id} onChange={set('data_subject_id')} placeholder="Ticket or customer reference" />
          <p className="text-xs text-gray-500">Name and email are removed from the request once the erasure completes; a hash of the email is kept as proof.</p>
        </fieldset>

        <label className="block text-sm">
          <span className="font-medium text-gray-700 dark:text-gray-300">Why it must be erased</span>
          <textarea rows={3} className={`${input} mt-1`} value={form.reason} onChange={set('reason')} placeholder="e.g. Subject withdrew consent and asked for erasure on 3 Dec" />
        </label>
        <label className="block text-sm">
          <span className="font-medium text-gray-700 dark:text-gray-300">Priority</span>
          <select className={`${input} mt-1`} value={form.priority} onChange={set('priority')}>
            <option value="low">Low</option><option value="normal">Normal</option><option value="high">High</option><option value="urgent">Urgent</option>
          </select>
        </label>
        {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}
      </form>
    </Drawer>
  );
}

const personName = (u) => u.display_name || [u.first_name, u.last_name].filter(Boolean).join(' ') || u.username;

function UserPicker({ value, onChange }) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  useEffect(() => {
    const q = query.trim();
    if (q.length < 2) { setResults([]); return undefined; }
    const t = setTimeout(() => {
      complianceAPI.searchUsers(q).then((d) => setResults(d?.users || [])).catch(() => setResults([]));
    }, 250);
    return () => clearTimeout(t);
  }, [query]);

  if (value) {
    return (
      <p className="flex items-center gap-2 rounded-md bg-gray-50 px-3 py-2 text-sm dark:bg-gray-700">
        <UserX className="h-4 w-4 text-gray-500" aria-hidden="true" />
        <span className="flex-1">{personName(value)} <span className="text-gray-500">{value.email}</span></span>
        <button type="button" onClick={() => onChange(null)} aria-label="Choose another person"><X className="h-4 w-4" aria-hidden="true" /></button>
      </p>
    );
  }
  return (
    <div className="space-y-1">
      <label className="relative block">
        <span className="sr-only">Search people</span>
        <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-gray-400" aria-hidden="true" />
        <input className={`${input} pl-8`} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search people by name or email" />
      </label>
      {results.length > 0 && (
        <ul className="max-h-48 divide-y divide-gray-100 overflow-y-auto rounded-md border border-gray-200 dark:divide-gray-700 dark:border-gray-700" aria-label="People">
          {results.map((u) => (
            <li key={u.id}>
              <button type="button" className="w-full px-3 py-1.5 text-left text-sm hover:bg-gray-50 dark:hover:bg-gray-700" onClick={() => onChange(u)}>
                {personName(u)} <span className="text-gray-500">{u.email}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

const inAWeek = () => new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 16);

export function ErasureDrawer({ requestId, me, onClose, onChanged, onError }) {
  // Changing compliance records: security admins and admins (auditors read)
  const { can } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_SECURITY);
  const [req, setReq] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [mode, setMode] = useState(''); // '', approve, reject, cancel, extend, execute
  const [text, setText] = useState('');
  const [at, setAt] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState('');

  const load = useCallback(() => {
    complianceAPI.getErasureRequest(requestId).then((d) => setReq(d.request)).catch((err) => setLoadError(err.message));
  }, [requestId]);
  useEffect(() => { load(); }, [load]);

  const act = async (fn, message) => {
    setBusy(true);
    setActionError('');
    try {
      await fn();
      setMode('');
      setText('');
      setAt('');
      load();
      onChanged(message);
    } catch (err) {
      setActionError(err.status === 403 ? 'Only security administrators can do this.' : err.message);
    } finally {
      setBusy(false);
    }
  };

  if (loadError) return <Drawer title="Erasure request" onClose={onClose}><p role="alert" className="text-sm text-red-700">{loadError}</p></Drawer>;
  if (!req) return <Drawer title="Erasure request" onClose={onClose}><p className="text-sm text-gray-500">Loading…</p></Drawer>;

  const mine = req.created_by?.id === me?.id;
  const waiting = awaitingApproval(req);
  const runnable = ['approved', 'failed'].includes(req.status) || (req.status === 'scheduled');
  const closable = OPEN.includes(req.status) && req.status !== 'executing';
  const d = deadline(req);
  const id = req.request_id;

  const actions = {
    approve: {
      label: 'Approve', cls: primary, needs: false,
      run: () => complianceAPI.approveErasureRequest(id, { comments: text, scheduledFor: at ? new Date(at).toISOString() : undefined }),
      done: at ? 'Approved. The erasure runs at the scheduled time.' : 'Approved. It can be run now.',
    },
    reject: { label: 'Reject', cls: danger, needs: true, run: () => complianceAPI.rejectErasureRequest(id, text), done: 'Request rejected.' },
    cancel: { label: 'Cancel request', cls: danger, needs: true, run: () => complianceAPI.cancelErasureRequest(id, text), done: 'Request cancelled.' },
    extend: {
      label: 'Extend deadline', cls: primary, needs: true,
      run: () => complianceAPI.extendErasureDeadline(id, new Date(at).toISOString(), text), done: 'Deadline extended.',
    },
    execute: { label: 'Erase now', cls: danger, needs: false, run: () => complianceAPI.executeErasureRequest(id), done: 'Erasure completed. The certificate is ready.' },
  };
  const current = actions[mode];
  const ready = current && (!current.needs || text.trim()) && (mode !== 'extend' || at);

  return (
    <Drawer wide title={subjectOf(req)} subtitle={`${REQUEST_TYPES[req.request_type] || req.request_type} · ${scopeOf(req)}`} onClose={onClose}
      footer={(
        <div className="space-y-2">
          {actionError && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{actionError}</p>}
          {!mode && (
            <div className="flex flex-wrap justify-end gap-2">
              {req.certificate_id && (
                <button type="button" className={button}
                  onClick={() => complianceAPI.downloadErasureCertificate(req.certificate_id).catch((err) => setActionError(err.message))}>
                  <Download className="h-4 w-4" aria-hidden="true" /> Certificate
                </button>
              )}
              {canManage && closable && !req.deadline_extension && <button type="button" className={button} onClick={() => { setMode('extend'); setAt(''); }}><CalendarClock className="h-4 w-4" aria-hidden="true" /> Extend deadline</button>}
              {canManage && waiting && !mine && <button type="button" className={button} onClick={() => setMode('reject')}>Reject</button>}
              {canManage && closable && <button type="button" className={button} onClick={() => setMode('cancel')}>Cancel request</button>}
              {canManage && waiting && !mine && <button type="button" className={primary} onClick={() => setMode('approve')}><Check className="h-4 w-4" aria-hidden="true" /> Approve</button>}
              {canManage && runnable && <button type="button" className={danger} onClick={() => setMode('execute')}><Eraser className="h-4 w-4" aria-hidden="true" /> {req.status === 'failed' ? 'Retry erasure' : 'Erase now'}</button>}
            </div>
          )}
          {mode && (
            <div className="space-y-2">
              {mode === 'execute' && (
                <p className="text-sm text-red-800 dark:text-red-200">
                  This permanently erases {scopeOf(req).toLowerCase()} and their stored content. It cannot be undone.
                </p>
              )}
              {mode === 'approve' && (
                <label className="block text-sm">
                  <span className="text-gray-700 dark:text-gray-300">Run at (optional; leave empty to run it yourself)</span>
                  <input type="datetime-local" className={`${input} mt-1`} value={at} onChange={(e) => setAt(e.target.value)} />
                </label>
              )}
              {mode === 'extend' && (
                <label className="block text-sm">
                  <span className="text-gray-700 dark:text-gray-300">New deadline (at most three months after the request)</span>
                  <input type="datetime-local" className={`${input} mt-1`} value={at} onChange={(e) => setAt(e.target.value)} min={inAWeek()} />
                </label>
              )}
              {mode !== 'execute' && (
                <textarea rows={2} aria-label={current.needs ? 'Reason' : 'Comment'} className={input} value={text} onChange={(e) => setText(e.target.value)}
                  placeholder={current.needs ? (mode === 'extend' ? 'Why more time is needed (the subject must be told)' : 'Reason') : 'Comment (optional)'} />
              )}
              <div className="flex justify-end gap-2">
                <button type="button" className={button} onClick={() => { setMode(''); setActionError(''); }}>Back</button>
                <button type="button" className={current.cls} disabled={busy || !ready} onClick={() => act(current.run, current.done)}>{busy ? 'Working…' : current.label}</button>
              </div>
            </div>
          )}
        </div>
      )}>
      <div className="flex flex-wrap items-center gap-3">
        <StatusBadge status={req.status} />
        {d && <span className={`text-sm ${d.tone}`}>{d.text}</span>}
        {req.deadline_extension && <span className="text-xs text-gray-500">Extended by {req.deadline_extension.by?.name}: {req.deadline_extension.reason}</span>}
      </div>
      {waiting && mine && <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:bg-amber-900/20 dark:text-amber-100">You recorded this request, so a different person must approve it.</p>}
      {req.status === 'failed' && req.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-900/30 dark:text-red-200">{req.error}</p>}

      <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
        {[
          ['Reason', req.reason],
          ['Received by', SOURCES[req.request_source] || req.request_source],
          ['Recorded', `${when(req.created_at)} by ${req.created_by?.name || 'unknown'}`],
          ['Priority', req.priority],
          req.approval && ['Approved', `${when(req.approval.at)} by ${req.approval.by?.name}${req.approval.reason ? `: ${req.approval.reason}` : ''}`],
          req.scheduled_for && ['Runs at', when(req.scheduled_for)],
          req.rejection && ['Rejected', `${when(req.rejection.at)} by ${req.rejection.by?.name}: ${req.rejection.reason}`],
          req.cancellation && ['Cancelled', `${when(req.cancellation.at)} by ${req.cancellation.by?.name}: ${req.cancellation.reason}`],
          req.executed_at && ['Erased', `${when(req.executed_at)}${req.executed_by ? ` by ${req.executed_by}` : ''}`],
        ].filter(Boolean).map(([k, v]) => (
          <div key={k}><dt className="text-xs text-gray-500">{k}</dt><dd className="text-gray-900 dark:text-gray-100">{v}</dd></div>
        ))}
      </dl>

      {req.status === 'completed' && (
        <section className="space-y-2 rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-sm dark:border-emerald-800 dark:bg-emerald-900/20">
          <h3 className="flex items-center gap-1.5 font-semibold text-emerald-900 dark:text-emerald-100"><FileCheck2 className="h-4 w-4" aria-hidden="true" /> Erasure record</h3>
          <p className="text-emerald-900 dark:text-emerald-100">
            {req.artifacts_deleted} artifact{req.artifacts_deleted === 1 ? '' : 's'} erased ({humanBytes(req.data_size_deleted)}).
            {req.personal_data_erased?.length > 0 && ` Personal data erased: ${req.personal_data_erased.join(', ')}.`}
          </p>
          {req.manifest_sha256 && <p className="break-all font-mono text-xs text-emerald-800 dark:text-emerald-200">Manifest SHA-256 {req.manifest_sha256}</p>}
          <p className="text-xs text-emerald-800 dark:text-emerald-200">
            {req.content_purged_at
              ? `Stored content removed ${when(req.content_purged_at)}.`
              : req.content_purge_failures > 0 ? `${req.content_purge_failures} stored file(s), or copies of them, could not be removed yet. SecureStor keeps trying.` : 'Stored content removal pending.'}
          </p>
        </section>
      )}

      {req.audit?.length > 0 && (
        <section aria-label="Audit trail" className="space-y-2">
          <h3 className={sectionTitle}>Audit trail</h3>
          <ol className="space-y-2 border-l border-gray-200 pl-4 dark:border-gray-700">
            {req.audit.map((a, i) => (
              // eslint-disable-next-line react/no-array-index-key
              <li key={i} className="text-sm">
                <span className="font-medium text-gray-900 dark:text-white">{AUDIT_LABELS[a.action] || a.action}</span>
                <span className="text-gray-500"> · {a.actor || 'system'} · {when(a.at)}</span>
              </li>
            ))}
          </ol>
        </section>
      )}
    </Drawer>
  );
}

export default DataErasureRequests;
