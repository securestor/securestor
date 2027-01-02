import React, { useMemo, useState } from 'react';
import {
  X, ShieldAlert, Bug, Scale, Boxes, CheckCircle2, XCircle, AlertTriangle, MinusCircle,
  HelpCircle, Loader2, Search, ExternalLink, ChevronDown, ChevronRight,
} from 'lucide-react';
import {
  SCAN_TYPES, COVERAGE, coverageOf, headline, sortBySeverity, matches,
  LICENSE_CATEGORY_LABELS, LICENSE_CATEGORY_ORDER,
} from './scanResultsModel';
import { shortName, shortVersion } from '../../../../utils/shorten';
import { safeUrl } from '../../../../utils/safeUrl';
import { scanTypeLabel } from '../../../../utils/scanType';

const TYPE_META = {
  vulnerability: { label: 'Vulnerability Scan', icon: Bug },
  malware: { label: 'Malware Scan', icon: ShieldAlert },
  license: { label: 'License Scan', icon: Scale },
  dependency: { label: 'Dependency Scan', icon: Boxes },
};

const STATUS_META = {
  [COVERAGE.COMPLETED]: { label: 'Completed', cls: 'bg-green-100 text-green-800', icon: CheckCircle2 },
  [COVERAGE.FAILED]: { label: 'Failed', cls: 'bg-red-100 text-red-800', icon: XCircle },
  [COVERAGE.UNAVAILABLE]: { label: 'Engine not installed', cls: 'bg-amber-100 text-amber-800', icon: AlertTriangle },
  [COVERAGE.SKIPPED]: { label: 'Not requested', cls: 'bg-gray-100 text-gray-600', icon: MinusCircle },
  [COVERAGE.UNVERIFIED]: { label: 'Not verified', cls: 'bg-amber-100 text-amber-800', icon: HelpCircle },
  [COVERAGE.PENDING]: { label: 'Running', cls: 'bg-blue-100 text-blue-800', icon: Loader2 },
  [COVERAGE.NONE]: { label: 'No results', cls: 'bg-gray-100 text-gray-600', icon: MinusCircle },
};

const TONE = {
  critical: 'text-red-700',
  high: 'text-orange-600',
  medium: 'text-yellow-700',
  ok: 'text-green-700',
};

const SEVERITY_BADGE = {
  critical: 'bg-red-100 text-red-800',
  high: 'bg-orange-100 text-orange-800',
  medium: 'bg-yellow-100 text-yellow-800',
  low: 'bg-green-100 text-green-800',
};

const PAGE = 100;

const formatDate = (d) => (d ? new Date(d).toLocaleString() : 'N/A');
const formatDuration = (s) => (s || s === 0 ? `${Math.floor(s / 60)}m ${s % 60}s` : 'N/A');

const SeverityBadge = ({ severity }) => {
  const s = (severity || '').toLowerCase();
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-medium uppercase ${SEVERITY_BADGE[s] || 'bg-gray-100 text-gray-700'}`}>
      {s || 'info'}
    </span>
  );
};

const StatusBadge = ({ status }) => {
  const meta = STATUS_META[status] || STATUS_META[COVERAGE.NONE];
  const Icon = meta.icon;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium ${meta.cls}`}>
      <Icon className={`h-3.5 w-3.5 ${status === COVERAGE.PENDING ? 'animate-spin' : ''}`} />
      {meta.label}
    </span>
  );
};

const Stat = ({ label, value, tone }) => (
  <div className="bg-gray-50 rounded-lg p-3 text-center">
    <div className={`text-2xl font-bold ${tone || 'text-gray-900'}`}>{value ?? 0}</div>
    <div className="text-xs text-gray-600 mt-0.5">{label}</div>
  </div>
);

const SearchBox = ({ value, onChange, placeholder }) => (
  <div className="relative flex-1 min-w-[12rem]">
    <Search className="h-4 w-4 text-gray-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
    <input
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={placeholder}
      className="w-full pl-8 pr-3 py-1.5 text-sm border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
    />
  </div>
);

const ShowMore = ({ shown, total, onMore }) =>
  total > shown ? (
    <button onClick={onMore} className="mt-2 text-sm text-blue-600 hover:underline">
      Show more ({total - shown} remaining)
    </button>
  ) : null;

const Empty = ({ children }) => <p className="text-sm text-gray-500 py-6 text-center">{children}</p>;

// CoverageBanner explains a scan type that did not fully run.
const CoverageBanner = ({ coverage }) => {
  const { status, message, engines, version, incomplete } = coverage;
  if (status === COVERAGE.COMPLETED && !incomplete) {
    if (!engines?.length) return null;
    return (
      <p className="text-xs text-gray-500 mb-3">
        Engines: {engines.join(', ')}{version ? ` · version ${version}` : ''}
        {message ? ` · ${message}` : ''}
      </p>
    );
  }
  const tone =
    status === COVERAGE.FAILED || incomplete
      ? 'bg-red-50 border-red-200 text-red-800'
      : status === COVERAGE.SKIPPED || status === COVERAGE.NONE
        ? 'bg-gray-50 border-gray-200 text-gray-700'
        : 'bg-amber-50 border-amber-200 text-amber-900';
  const title = {
    [COVERAGE.FAILED]: 'This check did not complete. Its absence of findings does not mean the artifact is clean.',
    [COVERAGE.UNAVAILABLE]: 'This check could not run on this server.',
    [COVERAGE.SKIPPED]: 'This check was not requested for this scan.',
    [COVERAGE.UNVERIFIED]: 'No verified result for this check.',
    [COVERAGE.PENDING]: 'The scan is still running.',
    [COVERAGE.NONE]: 'The scan produced no results.',
  }[status] || (incomplete ? 'Some engines failed, so these findings are incomplete.' : '');
  return (
    <div role="status" className={`border rounded-lg p-3 mb-4 text-sm ${tone}`}>
      <div className="font-medium">{title}</div>
      {message && <div className="mt-1 break-words">{message}</div>}
      {engines?.length > 0 && <div className="mt-1 text-xs opacity-80">Engines that ran: {engines.join(', ')}</div>}
    </div>
  );
};

// ---------- Vulnerabilities ----------

const VulnerabilityPanel = ({ data }) => {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('all');
  const [limit, setLimit] = useState(PAGE);
  const v = data || {};
  const rows = useMemo(
    () =>
      sortBySeverity(v.vulnerabilities).filter(
        (x) =>
          (severity === 'all' || (x.severity || '').toLowerCase() === severity) &&
          matches(x, query, ['id', 'cve', 'title', 'component', 'version', 'description'])
      ),
    [v.vulnerabilities, query, severity]
  );

  return (
    <div>
      <div className="grid grid-cols-3 md:grid-cols-6 gap-3 mb-4">
        <Stat label="Total" value={v.total_found} />
        <Stat label="Critical" value={v.critical} tone="text-red-600" />
        <Stat label="High" value={v.high} tone="text-orange-600" />
        <Stat label="Medium" value={v.medium} tone="text-yellow-600" />
        <Stat label="Low" value={v.low} tone="text-green-600" />
        <Stat label="Info" value={v.info} tone="text-gray-500" />
      </div>
      {v.total_found > 0 && (
        <>
          <div className="flex flex-wrap gap-2 mb-3 items-center">
            <SearchBox value={query} onChange={setQuery} placeholder="Search CVE, package, title" />
            {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
              <button
                key={s}
                onClick={() => setSeverity(s)}
                className={`px-2.5 py-1 rounded-full text-xs font-medium capitalize border ${
                  severity === s ? 'bg-blue-600 text-white border-blue-600' : 'bg-white text-gray-700 border-gray-300 hover:bg-gray-50'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
          <div className="overflow-x-auto border rounded-lg">
            <table className="min-w-full text-sm">
              <thead className="bg-gray-50 text-left text-xs text-gray-600 uppercase">
                <tr>
                  <th className="px-3 py-2">ID</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Package</th>
                  <th className="px-3 py-2">Fixed in</th>
                  <th className="px-3 py-2">CVSS</th>
                  <th className="px-3 py-2">Title</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.slice(0, limit).map((x, i) => {
                  const id = x.cve || x.id;
                  const url = /^CVE-\d{4}-\d+$/.test(id || '')
                    ? `https://nvd.nist.gov/vuln/detail/${id}`
                    : /^GHSA-/.test(id || '') ? `https://github.com/advisories/${id}` : null;
                  return (
                    <tr key={`${id}-${x.component}-${i}`} className="align-top">
                      <td className="px-3 py-2 font-mono text-xs whitespace-nowrap">
                        {url ? (
                          <a href={safeUrl(url)} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline inline-flex items-center gap-1">
                            {id}<ExternalLink className="h-3 w-3" />
                          </a>
                        ) : id}
                      </td>
                      <td className="px-3 py-2"><SeverityBadge severity={x.severity} /></td>
                      <td className="px-3 py-2 break-all">{x.component}{x.version ? `@${x.version}` : ''}</td>
                      <td className="px-3 py-2 text-green-700">{x.fixed_version || <span className="text-gray-400">none</span>}</td>
                      <td className="px-3 py-2">{x.score ? x.score.toFixed(1) : '—'}</td>
                      <td className="px-3 py-2 text-gray-700">{x.title || x.description}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {rows.length === 0 && <Empty>No findings match the filter.</Empty>}
          </div>
          <ShowMore shown={limit} total={rows.length} onMore={() => setLimit(limit + PAGE)} />
        </>
      )}
    </div>
  );
};

// ---------- Malware ----------

const MalwarePanel = ({ data, coverage }) => {
  const m = data || {};
  if (coverage.status !== COVERAGE.COMPLETED) return null;
  return (
    <div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        <Stat label="Files scanned" value={m.total_scanned} />
        <Stat label="Detections" value={m.threats_found} tone={m.threats_found > 0 ? 'text-red-600' : 'text-green-600'} />
        <Stat label="Infected files" value={m.infected_files} tone={m.infected_files > 0 ? 'text-red-600' : undefined} />
        <Stat label="Clean files" value={m.clean_files} tone="text-green-600" />
      </div>
      <p className="text-xs text-gray-500 mb-3">
        ClamAV {m.engine_version || ''}
        {m.signature_version ? ` · signatures v${m.signature_version}` : ''}
        {m.signature_date ? ` (${m.signature_date})` : ''}
      </p>
      {m.threats_found > 0 ? (
        <>
          <div className="bg-red-50 border border-red-200 rounded-lg p-3 mb-3 text-sm text-red-800">
            Malware was detected. Downloads of this artifact are blocked by the download gate.
          </div>
          <div className="overflow-x-auto border rounded-lg">
            <table className="min-w-full text-sm">
              <thead className="bg-gray-50 text-left text-xs text-gray-600 uppercase">
                <tr><th className="px-3 py-2">Signature</th><th className="px-3 py-2">Type</th><th className="px-3 py-2">File</th></tr>
              </thead>
              <tbody className="divide-y">
                {(m.threats || []).map((th) => (
                  <tr key={th.id}>
                    <td className="px-3 py-2 font-mono text-xs text-red-700">{th.name}</td>
                    <td className="px-3 py-2 capitalize">{th.type}</td>
                    <td className="px-3 py-2 break-all">{th.file_path}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : (
        <div className="bg-green-50 border border-green-200 rounded-lg p-3 text-sm text-green-800 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4" /> No malware detected in {m.total_scanned} file(s).
        </div>
      )}
    </div>
  );
};

// ---------- Licenses ----------

const CATEGORY_COLOR = {
  public_domain: 'bg-emerald-400', permissive: 'bg-green-500', weak_copyleft: 'bg-yellow-400',
  strong_copyleft: 'bg-orange-500', network_copyleft: 'bg-red-500', proprietary: 'bg-purple-500',
  unknown: 'bg-gray-400', undeclared: 'bg-gray-300',
};

const LicensePanel = ({ data, coverage }) => {
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState({});
  const [limit, setLimit] = useState(PAGE);
  const l = data || {};
  const cats = l.categories || {};
  const total = Object.values(cats).reduce((a, b) => a + b, 0);
  const rows = useMemo(
    () => (l.licenses || []).filter((x) => matches(x, query, ['id', 'name', 'type']) ||
      (x.components || []).some((c) => c.toLowerCase().includes(query.toLowerCase()))),
    [l.licenses, query]
  );
  if (coverage.status !== COVERAGE.COMPLETED) return null;

  return (
    <div>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="Components" value={l.total_components} />
        <Stat label="Distinct licenses" value={l.total_licenses} />
        <Stat label="Policy violations" value={l.non_compliant_licenses} tone={l.non_compliant_licenses > 0 ? 'text-red-600' : 'text-green-600'} />
        <Stat label="Unrecognised" value={l.unknown_licenses} tone={l.unknown_licenses > 0 ? 'text-yellow-600' : undefined} />
        <Stat label="No license" value={l.unlicensed_components} tone={l.unlicensed_components > 0 ? 'text-yellow-600' : undefined} />
      </div>

      {total > 0 && (
        <div className="mb-4">
          <div className="flex h-3 rounded overflow-hidden" aria-hidden="true">
            {LICENSE_CATEGORY_ORDER.filter((k) => cats[k]).map((k) => (
              <div key={k} className={CATEGORY_COLOR[k]} style={{ width: `${(cats[k] / total) * 100}%` }} title={`${LICENSE_CATEGORY_LABELS[k]}: ${cats[k]}`} />
            ))}
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1 mt-2 text-xs text-gray-600">
            {LICENSE_CATEGORY_ORDER.filter((k) => cats[k]).map((k) => (
              <span key={k} className="inline-flex items-center gap-1">
                <span className={`inline-block h-2.5 w-2.5 rounded-sm ${CATEGORY_COLOR[k]}`} />
                {LICENSE_CATEGORY_LABELS[k]}: {cats[k]}
              </span>
            ))}
          </div>
        </div>
      )}

      {l.policy_violations?.length > 0 && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-3 mb-4">
          <h4 className="text-sm font-semibold text-red-900 mb-2">Policy violations</h4>
          <ul className="space-y-1 text-sm text-red-800 max-h-40 overflow-y-auto">
            {l.policy_violations.map((pv) => <li key={pv.id}>• {pv.description}</li>)}
          </ul>
        </div>
      )}

      <p className="text-xs text-gray-500 mb-2">
        Denied by policy: {l.denied_licenses?.length ? l.denied_licenses.join(', ') : 'none'} (LICENSE_DENYLIST)
      </p>

      {rows.length > 0 || query ? (
        <>
          <div className="flex mb-3"><SearchBox value={query} onChange={setQuery} placeholder="Search license or component" /></div>
          <div className="overflow-x-auto border rounded-lg">
            <table className="min-w-full text-sm">
              <thead className="bg-gray-50 text-left text-xs text-gray-600 uppercase">
                <tr>
                  <th className="px-3 py-2">License</th><th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Risk</th><th className="px-3 py-2">Components</th><th className="px-3 py-2">Policy</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.slice(0, limit).map((x) => (
                  <React.Fragment key={x.id}>
                    <tr className="align-top">
                      <td className="px-3 py-2">
                        <button className="inline-flex items-start gap-1 text-left hover:text-blue-700" onClick={() => setOpen({ ...open, [x.id]: !open[x.id] })} aria-expanded={!!open[x.id]}>
                          {open[x.id] ? <ChevronDown className="h-4 w-4 mt-0.5" /> : <ChevronRight className="h-4 w-4 mt-0.5" />}
                          <span className="font-medium break-all">{x.name}</span>
                        </button>
                      </td>
                      <td className="px-3 py-2">{LICENSE_CATEGORY_LABELS[x.type] || x.type}</td>
                      <td className="px-3 py-2"><SeverityBadge severity={x.risk_level} /></td>
                      <td className="px-3 py-2">{x.component_count ?? x.components?.length}</td>
                      <td className="px-3 py-2">
                        {x.compliant ? <span className="text-green-700">Allowed</span> : <span className="text-red-700 font-medium">Denied</span>}
                      </td>
                    </tr>
                    {open[x.id] && (
                      <tr className="bg-gray-50">
                        <td colSpan={5} className="px-8 py-2 text-xs text-gray-700">
                          {x.obligations?.length > 0 && <div className="mb-1"><span className="font-medium">Obligations:</span> {x.obligations.join('; ')}</div>}
                          <div className="break-all"><span className="font-medium">Components:</span> {(x.components || []).join(', ')}
                            {x.component_count > (x.components || []).length && ` … and ${x.component_count - x.components.length} more`}</div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && <Empty>No licenses match the search.</Empty>}
          </div>
          <ShowMore shown={limit} total={rows.length} onMore={() => setLimit(limit + PAGE)} />
        </>
      ) : (
        <Empty>No declared licenses found.</Empty>
      )}
    </div>
  );
};

// ---------- Dependencies ----------

const UPDATE_BADGE = {
  major: 'bg-red-100 text-red-800',
  minor: 'bg-yellow-100 text-yellow-800',
  patch: 'bg-blue-100 text-blue-800',
  other: 'bg-gray-100 text-gray-700',
};

// LatestCell shows the registry's latest release and, when the component is
// behind it, how far (major, minor or patch).
const LatestCell = ({ dep }) => {
  if (!dep.latest_version) return <span className="text-gray-400" title="Latest version unknown">—</span>;
  if (!dep.is_outdated) return <span className="font-mono text-xs text-green-700" title="Up to date">{dep.latest_version}</span>;
  const kind = dep.update_type || 'other';
  return (
    <span className="inline-flex items-center gap-1.5 flex-wrap">
      <span className="font-mono text-xs">{dep.latest_version}</span>
      <span className={`px-1.5 py-0.5 rounded text-[11px] font-medium ${UPDATE_BADGE[kind] || UPDATE_BADGE.other}`}
        title={`A newer ${kind === 'other' ? '' : `${kind} `}release is available`}>
        {kind === 'other' ? 'outdated' : `${kind} behind`}
      </span>
    </span>
  );
};

const DependencyPanel = ({ data, coverage }) => {
  const [query, setQuery] = useState('');
  const [vulnOnly, setVulnOnly] = useState(false);
  const [outdatedOnly, setOutdatedOnly] = useState(false);
  const [ecosystem, setEcosystem] = useState('all');
  const [limit, setLimit] = useState(PAGE);
  const [showAdvisories, setShowAdvisories] = useState(false);
  const d = data || {};
  const ecosystems = Object.entries(d.ecosystems || {}).sort((a, b) => b[1] - a[1]);
  const rows = useMemo(
    () => (d.dependencies || []).filter(
      (x) => (!vulnOnly || x.vulnerabilities > 0) && (!outdatedOnly || x.is_outdated) &&
        (ecosystem === 'all' || x.ecosystem === ecosystem) &&
        matches(x, query, ['name', 'current_version', 'latest_version', 'purl', 'license'])
    ),
    [d.dependencies, query, vulnOnly, outdatedOnly, ecosystem]
  );
  if (coverage.status !== COVERAGE.COMPLETED) return null;

  return (
    <div>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="Components" value={d.total_dependencies} />
        <Stat label="Vulnerable" value={d.vulnerable_dependencies} tone={d.vulnerable_dependencies > 0 ? 'text-red-600' : 'text-green-600'} />
        <Stat label="Outdated" value={d.outdated_checked ? d.outdated_dependencies : '—'}
          tone={d.outdated_checked ? (d.outdated_dependencies > 0 ? 'text-yellow-600' : 'text-green-600') : 'text-gray-400'} />
        <Stat label="Advisories" value={d.security_advisories?.length} />
        <Stat label="Unknown version" value={d.unknown_dependencies} tone={d.unknown_dependencies > 0 ? 'text-yellow-600' : undefined} />
      </div>
      <p className="text-xs text-gray-500 mb-3">
        From the artifact's SBOM{d.sbom_format ? ` (${d.sbom_format})` : ''}.
        {d.outdated_checked
          ? ` Latest versions from the package registries (${d.latest_known || 0} found).`
          : !d.outdated_note && ' Latest-version (outdated) checks are not performed.'}
        {d.outdated_note && ` ${d.outdated_note}`}
      </p>

      {d.total_dependencies > 0 ? (
        <>
          <div className="flex flex-wrap gap-2 mb-3 items-center">
            <SearchBox value={query} onChange={setQuery} placeholder="Search component, version, purl" />
            <select value={ecosystem} onChange={(e) => setEcosystem(e.target.value)} aria-label="Ecosystem"
              className="text-sm border border-gray-300 rounded-md px-2 py-1.5">
              <option value="all">All ecosystems</option>
              {ecosystems.map(([k, n]) => <option key={k} value={k}>{k} ({n})</option>)}
            </select>
            <label className="inline-flex items-center gap-1.5 text-sm text-gray-700">
              <input type="checkbox" checked={vulnOnly} onChange={(e) => setVulnOnly(e.target.checked)} className="rounded border-gray-300" />
              Vulnerable only
            </label>
            {d.outdated_checked && (
              <label className="inline-flex items-center gap-1.5 text-sm text-gray-700">
                <input type="checkbox" checked={outdatedOnly} onChange={(e) => setOutdatedOnly(e.target.checked)} className="rounded border-gray-300" />
                Outdated only
              </label>
            )}
          </div>
          <div className="overflow-x-auto border rounded-lg">
            <table className="min-w-full text-sm">
              <thead className="bg-gray-50 text-left text-xs text-gray-600 uppercase">
                <tr>
                  <th className="px-3 py-2">Component</th><th className="px-3 py-2">Version</th>
                  {d.outdated_checked && <th className="px-3 py-2">Latest</th>}
                  <th className="px-3 py-2">Ecosystem</th><th className="px-3 py-2">License</th>
                  <th className="px-3 py-2">Vulns</th><th className="px-3 py-2">Max severity</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.slice(0, limit).map((x) => (
                  <tr key={x.id} className={x.vulnerabilities > 0 ? 'bg-red-50/40' : ''}>
                    <td className="px-3 py-2 break-all" title={x.purl}>{x.name}</td>
                    <td className="px-3 py-2 font-mono text-xs">{x.current_version || <span className="text-gray-400">unknown</span>}</td>
                    {d.outdated_checked && <td className="px-3 py-2"><LatestCell dep={x} /></td>}
                    <td className="px-3 py-2">{x.ecosystem}</td>
                    <td className="px-3 py-2 text-gray-700 break-all">{x.license || <span className="text-gray-400">—</span>}</td>
                    <td className="px-3 py-2">{x.vulnerabilities || 0}</td>
                    <td className="px-3 py-2">{x.max_severity ? <SeverityBadge severity={x.max_severity} /> : <span className="text-gray-400">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && <Empty>No components match the filter.</Empty>}
          </div>
          <ShowMore shown={limit} total={rows.length} onMore={() => setLimit(limit + PAGE)} />

          {d.security_advisories?.length > 0 && (
            <div className="mt-4">
              <button onClick={() => setShowAdvisories(!showAdvisories)} className="inline-flex items-center gap-1 text-sm font-medium text-gray-900" aria-expanded={showAdvisories}>
                {showAdvisories ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                Security advisories ({d.security_advisories.length})
              </button>
              {showAdvisories && (
                <ul className="mt-2 space-y-2 max-h-72 overflow-y-auto">
                  {d.security_advisories.map((a, i) => (
                    <li key={`${a.id}-${a.package}-${i}`} className="border rounded-lg p-2 text-sm">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-xs">{a.id}</span><SeverityBadge severity={a.severity} />
                        <span className="text-gray-700 break-all">{a.package}</span>
                        {a.patched_versions?.length > 0 && <span className="text-green-700 text-xs">fix: {a.patched_versions.join(', ')}</span>}
                      </div>
                      {a.title && <div className="text-gray-600 mt-1">{a.title}</div>}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </>
      ) : (
        <Empty>No software components were found in this artifact.</Empty>
      )}
    </div>
  );
};

// ---------- Modal ----------

const worstFirst = (scan) => {
  // Open the tab that most needs attention.
  const order = ['malware', 'vulnerability', 'license', 'dependency'];
  for (const key of order) {
    const h = headline(scan, key);
    if (h && (h.tone === 'critical' || h.tone === 'high')) return key;
  }
  return 'vulnerability';
};

export const ScanDetailsModal = ({ scan, onClose }) => {
  const [tab, setTab] = useState(() => worstFirst(scan));
  const results = scan.results;
  const coverage = useMemo(
    () => Object.fromEntries(SCAN_TYPES.map((t) => [t.key, coverageOf(scan, t.key)])),
    [scan]
  );
  const riskCls = {
    critical: 'text-red-700 bg-red-100', high: 'text-orange-700 bg-orange-100',
    medium: 'text-yellow-800 bg-yellow-100', low: 'text-green-700 bg-green-100',
  }[results?.risk_level] || 'text-gray-700 bg-gray-100';

  const panels = {
    vulnerability: <VulnerabilityPanel data={results?.vulnerability_results} />,
    malware: <MalwarePanel data={results?.malware_results} coverage={coverage.malware} />,
    license: <LicensePanel data={results?.license_results} coverage={coverage.license} />,
    dependency: <DependencyPanel data={results?.dependency_results} coverage={coverage.dependency} />,
  };

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-2 sm:p-4" role="dialog" aria-modal="true" aria-labelledby="scan-details-title">
      <div className="bg-white rounded-lg shadow-xl max-w-6xl w-full max-h-[92vh] overflow-y-auto mx-2">
        <div className="flex items-start justify-between p-4 sm:p-6 border-b sticky top-0 bg-white z-10">
          <div className="min-w-0">
            <h2 id="scan-details-title" className="text-xl font-semibold text-gray-900 break-words">
              {scan.artifact_name ? <span title={scan.artifact_name}>{shortName(scan.artifact_name)}</span> : 'Scan details'}
              {scan.artifact_name && scan.artifact_version && scan.artifact_version !== 'N/A' && (
                <span className="ml-2 font-normal text-gray-500" title={scan.artifact_version}>v{shortVersion(scan.artifact_version)}</span>
              )}
            </h2>
            <div className="text-xs text-gray-500 mt-1 flex flex-wrap gap-x-3">
              <span className="capitalize">{scan.status}</span>
              <span className="capitalize">{scanTypeLabel(scan.scan_type)} · {scan.priority}</span>
              <span>Started {formatDate(scan.started_at)}</span>
              <span>Duration {formatDuration(scan.duration)}</span>
            </div>
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600" aria-label="Close">
            <X className="h-6 w-6" />
          </button>
        </div>

        <div className="p-4 sm:p-6 space-y-5">
          {results && (
            <div className="flex flex-wrap items-center gap-4">
              <div className="text-3xl font-bold text-gray-900">{results.overall_score}<span className="text-base text-gray-500">/100</span></div>
              <span className={`px-3 py-1 rounded-full text-sm font-semibold uppercase ${riskCls}`}>{results.risk_level} risk</span>
              <p className="text-sm text-gray-700 flex-1 min-w-[16rem]">{results.summary}</p>
            </div>
          )}

          {scan.error_message && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
              <span className="font-semibold">Scan error: </span>{scan.error_message}
            </div>
          )}

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3" role="tablist" aria-label="Scan types">
            {SCAN_TYPES.map(({ key }) => {
              const meta = TYPE_META[key];
              const Icon = meta.icon;
              const c = coverage[key];
              const h = headline(scan, key);
              const active = tab === key;
              return (
                <button
                  key={key}
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(key)}
                  className={`text-left rounded-lg border p-3 transition ${active ? 'border-blue-500 ring-2 ring-blue-200 bg-blue-50/40' : 'border-gray-200 hover:border-gray-300'}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-sm font-medium text-gray-900">
                      <Icon className="h-4 w-4 text-gray-500" />{meta.label}
                    </span>
                  </div>
                  <div className="mt-2"><StatusBadge status={c.status} /></div>
                  {h ? (
                    <div className="mt-2">
                      <span className={`text-xl font-bold ${TONE[h.tone] || 'text-gray-900'}`}>{h.value}</span>
                      <span className="text-xs text-gray-600 ml-1">{h.label}</span>
                      {c.incomplete && <span className="ml-2 text-xs text-red-700">(incomplete)</span>}
                    </div>
                  ) : (
                    <div className="mt-2 text-xs text-gray-500 line-clamp-2">{c.message || '—'}</div>
                  )}
                </button>
              );
            })}
          </div>

          <div role="tabpanel" aria-label={TYPE_META[tab].label} className="border rounded-lg p-4">
            <h3 className="text-lg font-semibold text-gray-900 mb-3">{TYPE_META[tab].label} results</h3>
            <CoverageBanner coverage={coverage[tab]} />
            {(coverage[tab].status === COVERAGE.COMPLETED || (tab === 'vulnerability' && results?.vulnerability_results)) && panels[tab]}
          </div>

          {results?.recommendations?.length > 0 && (
            <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
              <h3 className="text-base font-semibold text-blue-900 mb-2">Recommendations</h3>
              <ul className="space-y-1">
                {results.recommendations.map((r, i) => (
                  <li key={i} className="flex items-start text-sm text-blue-800"><span className="text-blue-600 mr-2">•</span>{r}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
