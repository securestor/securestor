// scanResultsModel interprets the four result sections of a scan
// (vulnerability, malware, license, dependency) for display.
//
// Each section carries a coverage status from the API: completed, failed,
// unavailable (no engine installed) or skipped (not requested). Scans recorded
// before coverage existed have none: their vulnerability results are real, but
// their malware results were a placeholder that never ran an engine, and they
// have no license or dependency results. Those are shown as unverified, never
// as clean.

export const SCAN_TYPES = [
  { key: 'vulnerability', section: 'vulnerability_results', flag: 'vulnerability_scan' },
  { key: 'malware', section: 'malware_results', flag: 'malware_scan' },
  { key: 'license', section: 'license_results', flag: 'license_scan' },
  { key: 'dependency', section: 'dependency_results', flag: 'dependency_scan' },
];

export const COVERAGE = {
  COMPLETED: 'completed',
  FAILED: 'failed',
  UNAVAILABLE: 'unavailable',
  SKIPPED: 'skipped',
  UNVERIFIED: 'unverified', // recorded before this scan type really ran
  PENDING: 'pending', // the scan has not finished
  NONE: 'none', // the scan finished without results (failed or cancelled)
};

const FINISHED = ['completed', 'superseded'];

// coverageOf returns { status, message, engines, version, incomplete } for one scan type.
export const coverageOf = (scan, typeKey) => {
  const type = SCAN_TYPES.find((t) => t.key === typeKey);
  const results = scan?.results;
  const section = results?.[type.section];

  if (!results) {
    if (scan && !FINISHED.includes(scan.status) && scan.status !== 'failed' && scan.status !== 'cancelled') {
      return { status: COVERAGE.PENDING };
    }
    return { status: COVERAGE.NONE, message: scan?.error_message || undefined };
  }

  if (section && section.status) {
    return {
      status: section.status,
      message: section.message,
      engines: section.engines || [],
      version: section.engine_version,
      failedEngines: section.failed_engines || [],
      incomplete: (section.failed_engines || []).length > 0,
    };
  }

  // Results recorded before coverage was tracked.
  if (typeKey === 'vulnerability' && section) {
    return { status: COVERAGE.COMPLETED, engines: [], legacy: true };
  }
  if (scan?.[type.flag] === false) {
    return { status: COVERAGE.SKIPPED };
  }
  return {
    status: COVERAGE.UNVERIFIED,
    message:
      typeKey === 'malware'
        ? 'This scan predates real malware scanning: its "clean" result was a placeholder. Re-scan to check for malware.'
        : 'This scan predates this check. Re-scan to get results.',
  };
};

// headline returns the one-line result of a scan type, for its card.
export const headline = (scan, typeKey) => {
  const c = coverageOf(scan, typeKey);
  if (c.status !== COVERAGE.COMPLETED) return null;
  const r = scan.results;
  switch (typeKey) {
    case 'vulnerability': {
      const v = r.vulnerability_results || {};
      return { value: v.total_found || 0, label: 'findings', tone: severityTone(v) };
    }
    case 'malware': {
      const m = r.malware_results || {};
      return m.threats_found > 0
        ? { value: m.threats_found, label: 'detections', tone: 'critical' }
        : { value: m.total_scanned || 0, label: 'files clean', tone: 'ok' };
    }
    case 'license': {
      const l = r.license_results || {};
      const bad = l.non_compliant_licenses || 0;
      return bad > 0
        ? { value: bad, label: 'policy violations', tone: 'high' }
        : { value: l.total_licenses || 0, label: 'licenses', tone: l.risk_level === 'medium' ? 'medium' : 'ok' };
    }
    case 'dependency': {
      const d = r.dependency_results || {};
      return {
        value: `${d.vulnerable_dependencies || 0}/${d.total_dependencies || 0}`,
        label: 'vulnerable',
        tone: d.vulnerable_dependencies > 0 ? 'high' : 'ok',
      };
    }
    default:
      return null;
  }
};

const severityTone = (v) => {
  if (v.critical > 0) return 'critical';
  if (v.high > 0) return 'high';
  if (v.medium > 0) return 'medium';
  return 'ok';
};

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };

export const severityRank = (s) => SEVERITY_ORDER[(s || '').toLowerCase()] || 0;

// sortBySeverity orders findings most severe first, then by CVSS score.
export const sortBySeverity = (items) =>
  [...(items || [])].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity) || (b.score || 0) - (a.score || 0)
  );

// matches reports whether any of the given fields contains the query (case-insensitive).
export const matches = (item, query, fields) => {
  const q = (query || '').trim().toLowerCase();
  if (!q) return true;
  return fields.some((f) => String(item?.[f] ?? '').toLowerCase().includes(q));
};

export const LICENSE_CATEGORY_LABELS = {
  public_domain: 'Public domain',
  permissive: 'Permissive',
  weak_copyleft: 'Weak copyleft',
  strong_copyleft: 'Strong copyleft',
  network_copyleft: 'Network copyleft',
  proprietary: 'Proprietary / source-available',
  unknown: 'Unrecognised',
  undeclared: 'No license declared',
};

export const LICENSE_CATEGORY_ORDER = Object.keys(LICENSE_CATEGORY_LABELS);
