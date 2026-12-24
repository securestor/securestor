import React from 'react';
import { platformApi } from './platformApi';
import { Badge, Facts, HealthBadge, Loaded, Page, Panel, RefreshButton, Table, count, health, size, td, useLoad, when } from './ui';

const JOBS = {
  'tenant-purge': 'Delete tenants after their grace period',
  'audit-checkpoint': 'Sign audit log checkpoints',
  compliance: 'Retention, erasure and compliance checks',
  'compliance-posture-snapshot': 'Compliance snapshots',
  'notification-retention': 'Remove old notifications',
  'replication-health': 'Check replication nodes',
  promotions: 'Lifecycle promotions',
  'proxy-shared-cache-gc': 'Clean the shared proxy cache',
};

const PlatformInfrastructure = () => {
  const state = useLoad(platformApi.infrastructure);
  return (
    <Page title="Infrastructure" subtitle="Checked when you open or refresh this page."
      actions={<RefreshButton onClick={state.reload} loading={state.loading} />}>
      <Loaded state={state}>
        {(i) => (
          <>
            <Panel title="Health" description={`Checked ${when(i.checked_at)}`} actions={<HealthBadge status={i.overall} />}>
              <ul className="grid gap-4 md:grid-cols-2">
                {i.components.map((c) => {
                  const h = health(c.status);
                  return (
                    <li key={c.name} className="flex gap-3">
                      <h.icon className={`mt-0.5 h-5 w-5 shrink-0 ${h.color}`} aria-hidden="true" />
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-gray-900 dark:text-white">{c.label} <span className="font-normal text-gray-500 dark:text-gray-400">· {h.label}</span></p>
                        <p className="break-words text-sm text-gray-600 dark:text-gray-400">{c.message}</p>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </Panel>
            <Panel title="Servers" description="API servers seen in the last day." flush>
              <Table label="Servers" columns={['Server', 'Version', 'Started', 'Last seen', 'State']} empty="No server has reported yet.">
                {i.servers.map((n) => (
                  <tr key={n.id}>
                    <td className={`${td} font-medium text-gray-900 dark:text-white`}>{n.hostname}{n.id === i.this_server && <span className="ml-2 text-xs text-gray-500">answered this page</span>}</td>
                    <td className={`${td} break-all`}>{n.version || 'unknown'}</td><td className={td}>{when(n.started_at)}</td><td className={td}>{when(n.last_heartbeat)}</td>
                    <td className={td}><Badge tone={n.alive ? 'green' : 'gray'}>{n.alive ? 'Running' : 'Stopped'}</Badge></td>
                  </tr>
                ))}
              </Table>
            </Panel>
            <div className="grid gap-6 lg:grid-cols-2">
              {i.database && (
                <Panel title="Database">
                  <Facts rows={[['Version', `PostgreSQL ${i.database.version}`], ['Size', size(i.database.size_bytes)],
                    ['Connections', `${i.database.connections} of ${i.database.max_connections}`], ['Response time', `${i.database.latency_ms.toFixed(1)} ms`]]} />
                </Panel>
              )}
              {i.storage && (
                <Panel title="Artifact storage">
                  {i.storage.kind === 'object_store' ? <Facts rows={[['Object store', i.storage.object_store]]} /> : (
                    <div className="space-y-3 text-sm text-gray-700 dark:text-gray-300">
                      <Facts rows={[['Layout', `${i.storage.data_shards} data + ${i.storage.parity_shards} parity shards`], ['Volumes that can fail', String(i.storage.disk_failures_tolerated)]]} />
                      {i.storage.shared_device && <p className="text-amber-700 dark:text-amber-300">Some volumes are on the same disk, so they fail together.</p>}
                      <ul className="space-y-1">
                        {(i.storage.volumes || []).map((v) => (
                          <li key={v.path} className="flex flex-wrap justify-between gap-2"><span className="break-all font-mono text-xs">{v.path}</span>
                            <span>{v.error || `${size(v.free_bytes)} free of ${size(v.total_bytes)}`}</span></li>
                        ))}
                      </ul>
                    </div>
                  )}
                </Panel>
              )}
            </div>
            <Panel title="Scanning" flush={i.scan_mode === 'worker'}>
              {i.scan_mode === 'embedded' ? <p className="text-sm text-gray-600 dark:text-gray-300">Scanners run inside the API servers. No separate scan workers are set up.</p> : (
                <Table label="Scan workers" columns={['Worker', 'Scans', 'Isolation', 'Last seen', 'State']} empty="No scan worker has connected in the last hour.">
                  {i.scan_workers.map((w) => (
                    <tr key={w.id}><td className={`${td} break-all`}>{w.id}</td><td className={td}>{w.busy} of {w.slots} busy</td><td className={td}>{w.isolation}</td><td className={td}>{when(w.seen)}</td>
                      <td className={td}><Badge tone={w.connected && w.ready ? 'green' : w.connected ? 'amber' : 'gray'}>{w.connected ? (w.ready ? 'Ready' : 'Starting') : 'Disconnected'}</Badge></td></tr>
                  ))}
                </Table>
              )}
            </Panel>
            <Panel title="Background jobs" description={`${count(i.jobs.length)} jobs; each runs on one server at a time.`} flush>
              <Table label="Background jobs" columns={['Job', 'State']} empty="No jobs to show.">
                {i.jobs.map((j) => (
                  <tr key={j.name}><td className={td}>{JOBS[j.name] || j.name}</td>
                    <td className={td}><Badge tone={j.running ? 'green' : 'amber'}>{j.running ? (j.here ? 'Running here' : 'Running on another server') : 'Not running'}</Badge></td></tr>
                ))}
              </Table>
            </Panel>
          </>
        )}
      </Loaded>
    </Page>
  );
};
export default PlatformInfrastructure;
