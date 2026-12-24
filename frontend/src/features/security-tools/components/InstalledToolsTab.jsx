import React, { useState } from 'react';
import { Activity, CheckCircle, AlertTriangle, XCircle, Search } from 'lucide-react';
import securityToolsService from '../services/securityToolsService';

const STATUS = {
  healthy: { label: 'Ready', icon: CheckCircle, cls: 'bg-green-100 text-green-800' },
  degraded: { label: 'Limited', icon: AlertTriangle, cls: 'bg-yellow-100 text-yellow-800' },
  missing: { label: 'Not installed', icon: XCircle, cls: 'bg-red-100 text-red-800' },
};

const StatusBadge = ({ status }) => {
  const { label, icon: Icon, cls } = STATUS[status] || STATUS.missing;
  return (
    <span className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-1 text-xs font-medium ${cls}`}>
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      {label}
    </span>
  );
};

/** "syft 1.57.2, grype 0.122.1", or where the scanner comes from. */
export const describePrograms = (programs = []) => (programs.length === 0
  ? 'Part of SecureStor'
  : programs.map((p) => `${p.name} ${p.version || '(version unknown)'}`).join(', '));

const Fact = ({ label, children }) => (
  <div>
    <dt className="text-xs text-gray-500">{label}</dt>
    <dd className="text-sm text-gray-900 break-words">{children}</dd>
  </div>
);

const ToolCard = ({ tool }) => {
  const [check, setCheck] = useState(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState('');
  const usage = tool.usage || {};
  const workflows = tool.workflows || [];
  const types = tool.supported_types || [];

  const runCheck = async () => {
    setChecking(true);
    setError('');
    try {
      setCheck(await securityToolsService.healthCheck(tool.id));
    } catch (err) {
      setCheck(null);
      setError(err.message);
    } finally {
      setChecking(false);
    }
  };

  return (
    <li className="flex flex-col rounded-lg border border-gray-200 bg-white p-5">
      <div className="flex items-start justify-between gap-3">
        <h3 className="min-w-0 break-words font-semibold text-gray-900">{tool.name}</h3>
        <StatusBadge status={tool.status} />
      </div>
      {tool.message && <p className="mt-2 text-sm text-gray-600">{tool.message}</p>}

      <dl className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
        {tool.status === 'missing'
          ? <Fact label="Needs">{(tool.programs || []).map((p) => p.name).join(', ')}</Fact>
          : <Fact label="Version">{describePrograms(tool.programs)}</Fact>}
        <Fact label="Scans, last 30 days">
          {usage.scans_30d || 0}
          {usage.last_used && <span className="text-gray-500"> · last {new Date(usage.last_used).toLocaleString()}</span>}
        </Fact>
        <Fact label="Artifact types">{types.length > 0 ? types.join(', ') : 'Any'}</Fact>
        <Fact label="Built-in workflows that run it">{workflows.length > 0 ? workflows.join(', ') : 'None'}</Fact>
      </dl>

      {tool.status !== 'missing' && (
        <div className="mt-4 border-t border-gray-100 pt-3">
          <button
            type="button"
            onClick={runCheck}
            disabled={checking}
            aria-label={`Check ${tool.name}`}
            className="inline-flex items-center gap-1.5 rounded px-2 py-1 text-sm font-medium text-blue-700 hover:bg-blue-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 disabled:opacity-50"
          >
            <Activity className={`h-4 w-4 ${checking ? 'animate-spin' : ''}`} aria-hidden="true" />
            {checking ? 'Checking…' : 'Check now'}
          </button>
          <div aria-live="polite">
            {error && <p className="mt-2 text-sm text-red-700">{error}</p>}
            {check && (
              <ul className="mt-2 space-y-1 text-sm">
                {(check.checks || []).map((c) => (
                  <li key={c.name} className={c.passed ? 'text-green-800' : 'text-red-800'}>
                    {c.passed ? 'OK' : 'Failed'}: {c.name}{c.message ? ` (${c.message})` : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </li>
  );
};

export const InstalledToolsTab = ({ tools = [] }) => {
  const [query, setQuery] = useState('');
  const q = query.trim().toLowerCase();
  const shown = tools.filter((t) => !q
    || [t.name, ...(t.supported_types || []), ...(t.programs || []).map((p) => p.name)].some((v) => v.toLowerCase().includes(q)));

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <p className="max-w-2xl text-sm text-gray-600">
          These scanners come with the server image and are updated with it. To choose which ones run, use Scan Workflows.
        </p>
        <div className="relative">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-gray-400" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Name or artifact type"
            aria-label="Filter scanners"
            className="w-full rounded-lg border border-gray-300 py-2 pl-9 pr-3 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500 md:w-64"
          />
        </div>
      </div>
      {shown.length === 0 ? (
        <p className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-600">
          {tools.length === 0 ? 'This server has no scanners.' : 'No scanner matches the filter.'}
        </p>
      ) : (
        <ul className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {shown.map((tool) => <ToolCard key={tool.id} tool={tool} />)}
        </ul>
      )}
    </div>
  );
};

export default InstalledToolsTab;
