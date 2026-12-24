import React, { useState } from 'react';
import { Download } from 'lucide-react';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useToast } from '../../context/ToastContext';
import { licenseApi } from './platformApi';
import { Loaded, Page, Panel, RefreshButton, Table, UsageRow, button, count, input, size, td, useLoad, when } from './ui';

const METRICS = {
  storage_bytes: 'Storage', artifacts: 'Artifacts', users: 'Users', repositories: 'Repositories', tenants: 'Tenants', nodes: 'Servers',
};
const RANGES = { 30: 'Last 30 days', 90: 'Last 90 days', 365: 'Last 12 months', 760: 'All kept (25 months)' };
export const metricText = (metric, value) => (metric === 'storage_bytes' ? size(value) : count(value));

const ChartTip = ({ active, payload, label, metric }) => (active && payload?.length ? (
  <div className="rounded-md border border-gray-200 bg-white px-3 py-2 text-xs text-gray-700 shadow dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200">
    <p>{label}</p><p className="text-sm font-semibold">{metricText(metric, payload[0].value)}</p>
  </div>
) : null);

const History = ({ history, metric }) => {
  if (history.length < 2) {
    return <p className="p-4 text-sm text-gray-600 dark:text-gray-300">Usage is recorded once a day from now on. The chart appears after the second day.</p>;
  }
  return (
    <div className="p-4 text-[#257de0] dark:text-[#338ced]" role="img" aria-label={`${METRICS[metric]} per day. The table below has the same figures.`}>
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={history} margin={{ top: 8, right: 16, bottom: 0, left: 8 }}>
          <CartesianGrid vertical={false} stroke="#9ca3af" strokeOpacity={0.25} />
          <XAxis dataKey="day" tick={{ fontSize: 11, fill: '#6b7280' }} tickLine={false} axisLine={false} minTickGap={48} />
          <YAxis width={72} tick={{ fontSize: 11, fill: '#6b7280' }} tickLine={false} axisLine={false} allowDecimals={false} tickFormatter={(v) => metricText(metric, v)} />
          <Tooltip content={<ChartTip metric={metric} />} cursor={{ stroke: '#9ca3af' }} />
          <Line type="linear" dataKey={metric} stroke="currentColor" strokeWidth={2} dot={history.length < 15 ? { r: 4, fill: 'currentColor' } : false} activeDot={{ r: 5 }} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
};

const UsagePage = () => {
  const { showError } = useToast();
  const [days, setDays] = useState(90);
  const [metric, setMetric] = useState('storage_bytes');
  const usage = useLoad(licenseApi.usage);
  const history = useLoad(() => licenseApi.usageHistory(days), [days]);
  const report = (format) => licenseApi.downloadReport(format, days).catch((e) => showError(e.message));
  return (
    <Page title="Usage" subtitle="What the installation uses against its license. It is counted every 5 minutes."
      actions={<><RefreshButton loading={usage.loading || history.loading} onClick={() => { usage.reload(); history.reload(); }} />
        <button type="button" className={button} onClick={() => report('csv')}><Download className="h-4 w-4" aria-hidden="true" /> Report (CSV)</button>
        <button type="button" className={button} onClick={() => report('json')}><Download className="h-4 w-4" aria-hidden="true" /> Report (JSON)</button></>}>
      <Loaded state={usage}>
        {(u) => (
          <Panel title="Now" description={`Counted ${when(u.last_calculated_at)}`}>
            <div className="grid gap-x-10 gap-y-5 md:grid-cols-2">
              {u.items.map((i) => (
                <div key={i.resource}><UsageRow item={i} storageBytes={u.current_storage_bytes} />
                  <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">Highest with this license: {i.resource === 'storage_gb' ? size(Math.max(u.peak_storage_bytes, u.current_storage_bytes)) : count(i.peak)}</p></div>
              ))}
            </div>
          </Panel>
        )}
      </Loaded>
      <Panel title="Over time" description="The highest value of each day. Reports use the same range and contain counts only, no names." flush
        actions={<span className="flex flex-wrap gap-2">
          <select aria-label="Resource" className={`${input} !w-auto`} value={metric} onChange={(e) => setMetric(e.target.value)}>{Object.entries(METRICS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          <select aria-label="Period" className={`${input} !w-auto`} value={days} onChange={(e) => setDays(Number(e.target.value))}>{Object.entries(RANGES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></span>}>
        <Loaded state={history}>
          {(h) => (
            <>
              <History history={h.history} metric={metric} />
              <div className="max-h-80 overflow-y-auto border-t border-gray-200 dark:border-gray-700">
                <Table label="Usage per day" columns={['Day', ...Object.values(METRICS)]} empty="Nothing recorded yet.">
                  {[...h.history].reverse().map((d) => <tr key={d.day}><td className={`${td} whitespace-nowrap`}>{d.day}</td>{Object.keys(METRICS).map((m) => <td key={m} className={td}>{metricText(m, d[m])}</td>)}</tr>)}
                </Table>
              </div>
            </>
          )}
        </Loaded>
      </Panel>
    </Page>
  );
};
export default UsagePage;
