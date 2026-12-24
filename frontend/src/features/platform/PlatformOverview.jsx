import React from 'react';
import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react';
import { platformApi } from './platformApi';
import { Badge, HealthBadge, Loaded, Page, Panel, RefreshButton, Stat, UsageRow, count, day, health, size, useLoad, when } from './ui';

const SEVERITY = {
  critical: { icon: XCircle, color: 'text-red-600 dark:text-red-400', label: 'Critical' },
  warning: { icon: AlertTriangle, color: 'text-amber-600 dark:text-amber-400', label: 'Warning' },
  info: { icon: Info, color: 'text-blue-600 dark:text-blue-400', label: 'Note' },
};

const licenseDetail = (l) => {
  if (!l) return '';
  if (l.community) return 'Free edition, no expiry';
  if (l.read_only) return 'Read-only';
  if (l.in_grace_period) return 'Expired, in grace period';
  return `Until ${day(l.expires_at)}`;
};

const PlatformOverview = ({ open }) => {
  const state = useLoad(platformApi.overview);
  return (
    <Page title="Platform Overview" subtitle="The whole installation, across every tenant."
      actions={<RefreshButton onClick={state.reload} loading={state.loading} />}>
      <Loaded state={state}>
        {(o) => {
          const used = Object.fromEntries((o.usage || []).map((u) => [u.resource, u]));
          return (
            <>
              <Panel title="Needs attention">
                {o.attention.length === 0 ? (
                  <p className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
                    <CheckCircle2 className="h-4 w-4 text-green-600" aria-hidden="true" /> Nothing needs attention.
                  </p>
                ) : (
                  <ul className="divide-y divide-gray-100 dark:divide-gray-700/60">
                    {o.attention.map((a) => {
                      const s = SEVERITY[a.severity] || SEVERITY.info;
                      return (
                        <li key={a.code} className="flex items-start gap-3 py-2 first:pt-0 last:pb-0">
                          <s.icon className={`mt-0.5 h-4 w-4 shrink-0 ${s.color}`} aria-hidden="true" />
                          <p className="flex-1 text-sm text-gray-800 dark:text-gray-200"><span className="sr-only">{s.label}: </span>{a.message}</p>
                          <button type="button" className="text-sm font-medium text-blue-600 hover:underline dark:text-blue-400" onClick={() => open(a.screen)}>Open</button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Panel>
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                <Stat label="Tenants" value={count(o.tenants.total)} onClick={() => open('super-admin-tenants')}
                  detail={`${o.tenants.active} active${o.tenants.suspended ? `, ${o.tenants.suspended} suspended` : ''}${o.tenants.pending_deletion ? `, ${o.tenants.pending_deletion} to be deleted` : ''}`} />
                <Stat label="Users" value={used.users ? count(used.users.current) : '–'} detail="Active people" onClick={() => open('usage-dashboard')} />
                <Stat label="Artifacts" value={used.artifacts ? count(used.artifacts.current) : '–'}
                  detail={o.storage_bytes === undefined ? '' : `${size(o.storage_bytes)} stored`} onClick={() => open('usage-dashboard')} />
                <Stat label="Platform administrators" value={o.administrators.active}
                  detail={o.administrators.without_mfa ? `${o.administrators.without_mfa} without two-step sign-in` : 'All use two-step sign-in'} onClick={() => open('super-admin-security')} />
              </div>
              <div className="grid gap-6 lg:grid-cols-2">
                <Panel title="License and limits" description={o.counted_at ? `Usage counted ${when(o.counted_at)}` : ''}
                  actions={o.license && <Badge tone={o.license.read_only || o.license.in_grace_period ? 'red' : 'blue'}>{o.license.plan}</Badge>}>
                  <p className="mb-4 text-sm text-gray-600 dark:text-gray-300">{licenseDetail(o.license)}</p>
                  <div className="space-y-4">{(o.usage || []).map((u) => <UsageRow key={u.resource} item={u} storageBytes={o.storage_bytes} />)}</div>
                </Panel>
                <Panel title="Infrastructure" actions={<HealthBadge status={o.health} />}>
                  <p className="text-sm text-gray-600 dark:text-gray-300">
                    {o.health === 'healthy' ? 'Every part that is configured answers.' : `At least one part is ${health(o.health).label.toLowerCase()}. See Needs attention.`}
                  </p>
                  <button type="button" className="mt-3 text-sm font-medium text-blue-600 hover:underline dark:text-blue-400" onClick={() => open('super-admin-infrastructure')}>See every check</button>
                </Panel>
              </div>
            </>
          );
        }}
      </Loaded>
    </Page>
  );
};
export default PlatformOverview;
