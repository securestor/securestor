import React, { useCallback, useEffect, useState } from 'react';
import securityToolsService from '../services/securityToolsService';

/** The scan settings the server uses now. They are changed in its environment. */
export const SettingsTab = () => {
  const [groups, setGroups] = useState(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      setGroups(await securityToolsService.settings());
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  if (error) {
    return (
      <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">
        <p>{error}</p>
        <button type="button" onClick={load} className="mt-2 font-medium underline">Try again</button>
      </div>
    );
  }
  if (!groups) return <p className="text-gray-600" aria-busy="true">Loading settings…</p>;

  return (
    <div className="space-y-6">
      <p className="max-w-3xl text-sm text-gray-600">
        These are the values the server uses now. To change one, set the variable shown under it in the server&apos;s
        environment (<code className="font-mono">.env</code> for Docker Compose) and recreate the API container.
        Limits for a single workflow are set in Scan Workflows.
      </p>
      {groups.map((group) => (
        <section key={group.title} aria-label={group.title} className="rounded-lg border border-gray-200 bg-white">
          <h3 className="border-b border-gray-200 px-5 py-3 font-semibold text-gray-900">{group.title}</h3>
          <dl className="divide-y divide-gray-100">
            {group.items.map((item) => (
              <div key={item.label} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-2 sm:gap-4">
                <dt className="min-w-0 text-sm text-gray-700">
                  {item.label}
                  {item.key && <code className="block break-all font-mono text-xs text-gray-500">{item.key}</code>}
                  {item.help && <span className="block text-xs text-gray-500">{item.help}</span>}
                </dt>
                <dd className="break-words text-sm font-medium text-gray-900">{item.value}</dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
    </div>
  );
};

export default SettingsTab;
