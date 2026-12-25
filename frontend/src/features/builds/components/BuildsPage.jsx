import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { GitCommit, X, RefreshCw } from 'lucide-react';
import { buildsService } from '../buildsService';
import { BuildDetails, StatusBadge, VerifiedBadge, when } from './BuildDetails';

const PAGE = 50;

export function BuildsPage() {
  const [names, setNames] = useState([]);
  const [page, setPage] = useState({ builds: [], total: 0 });
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  // The open build and the build name are in the URL, so an artifact's page and
  // a project can link here.
  const [searchParams, setSearchParams] = useSearchParams();
  const [filter, setFilter] = useState({ name: searchParams.get('name') || '', status: '', verified: '' });
  const open = searchParams.get('build');
  const setOpen = (id) => setSearchParams(id ? { build: id } : {}, { replace: true });

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    const verified = filter.verified === '' ? undefined : filter.verified === 'true';
    return buildsService.list({ name: filter.name, status: filter.status, verified, limit: PAGE, offset })
      .then(setPage)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [filter, offset]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => { buildsService.names().then(setNames).catch(() => {}); }, []);

  const change = (key) => (e) => { setOffset(0); setFilter((f) => ({ ...f, [key]: e.target.value })); };
  const select = 'rounded-md border border-gray-300 bg-white px-2 py-1.5 text-sm dark:border-gray-600 dark:bg-gray-700 dark:text-white';

  return (
    <div className="space-y-4 p-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-gray-900 dark:text-white">Builds</h1>
          <p className="mt-1 max-w-3xl text-sm text-gray-600 dark:text-gray-300">
            CI runs and what they produced. Builds marked CI verified were reported by a pipeline that signed in
            with its identity token, so their commit, branch and run come from the CI system itself.
            Use <code className="rounded bg-gray-100 px-1 dark:bg-gray-700">require=ci</code> on the policy check
            to accept only artifacts from a verified, passed build.
          </p>
        </div>
        <button type="button" onClick={load} aria-label="Refresh builds"
          className="rounded-md border border-gray-300 p-2 text-gray-600 hover:bg-gray-50 dark:border-gray-600 dark:text-gray-300">
          <RefreshCw className="h-4 w-4" />
        </button>
      </div>

      <div className="flex flex-wrap gap-3">
        <label className="text-sm text-gray-700 dark:text-gray-300">
          Build{' '}
          <select aria-label="Build name" value={filter.name} onChange={change('name')} className={select}>
            <option value="">All</option>
            {filter.name && !names.includes(filter.name) && <option value={filter.name}>{filter.name}</option>}
            {names.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <label className="text-sm text-gray-700 dark:text-gray-300">
          Status{' '}
          <select aria-label="Status" value={filter.status} onChange={change('status')} className={select}>
            <option value="">All</option>
            <option value="running">Running</option>
            <option value="passed">Passed</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
        </label>
        <label className="text-sm text-gray-700 dark:text-gray-300">
          Source{' '}
          <select aria-label="Source" value={filter.verified} onChange={change('verified')} className={select}>
            <option value="">All</option>
            <option value="true">CI verified</option>
            <option value="false">Unverified</option>
          </select>
        </label>
      </div>

      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {open && (
        <BuildDetails id={open}>
          <button type="button" onClick={() => setOpen(null)} aria-label="Close build" className="text-gray-500 hover:text-gray-800">
            <X className="h-5 w-5" />
          </button>
        </BuildDetails>
      )}

      <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
        <table className="min-w-full text-sm">
          <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500 dark:bg-gray-900/40">
            <tr>
              <th className="px-4 py-2">Build</th>
              <th className="px-4 py-2">Status</th>
              <th className="px-4 py-2">Source</th>
              <th className="px-4 py-2">Commit</th>
              <th className="px-4 py-2">Artifacts</th>
              <th className="px-4 py-2">Started</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
            {page.builds.map((b) => (
              <tr key={b.id} className="hover:bg-gray-50 dark:hover:bg-gray-700/40">
                <td className="px-4 py-2">
                  <button type="button" onClick={() => setOpen(b.id)} className="font-medium text-blue-600 hover:underline">
                    {b.name} #{b.number}
                  </button>
                  {b.version && <span className="ml-2 text-gray-500">{b.version}</span>}
                </td>
                <td className="px-4 py-2"><StatusBadge status={b.status} /></td>
                <td className="px-4 py-2"><VerifiedBadge build={b} /></td>
                <td className="px-4 py-2 font-mono text-xs">
                  {b.commit ? <span className="inline-flex items-center gap-1"><GitCommit className="h-3 w-3" aria-hidden="true" />{b.commit.slice(0, 10)}</span> : '—'}
                  {b.ref && <span className="ml-2 text-gray-500">{b.ref.replace(/^refs\/(heads|tags)\//, '')}</span>}
                </td>
                <td className="px-4 py-2">{b.artifact_count}</td>
                <td className="px-4 py-2 text-gray-600 dark:text-gray-300">{when(b.started_at)}</td>
              </tr>
            ))}
            {!loading && page.builds.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-gray-500">
                No builds yet. Report one from CI with <code>securestor-cli build start</code>, or POST /api/v1/builds.
              </td></tr>
            )}
          </tbody>
        </table>
      </div>

      {page.total > PAGE && (
        <div className="flex items-center justify-end gap-3 text-sm">
          <span className="text-gray-500">{offset + 1}–{Math.min(offset + PAGE, page.total)} of {page.total}</span>
          <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}
            className="rounded border px-2 py-1 disabled:opacity-40">Previous</button>
          <button type="button" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}
            className="rounded border px-2 py-1 disabled:opacity-40">Next</button>
        </div>
      )}
    </div>
  );
}

export default BuildsPage;
