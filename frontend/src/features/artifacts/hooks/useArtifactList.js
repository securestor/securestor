import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import ArtifactAPI from '../../../services/api/artifactAPI';

// The artifact inventory's state lives in the URL query string, so a filtered
// view can be bookmarked, shared and survives a reload. Every filter is applied
// by the server across all of the tenant's artifacts (GET /artifacts), and the
// counts come from GET /artifacts/summary with the same filters.

export const PAGE_SIZES = [25, 50, 100, 200];

// Views are the tabs above the list; each is a server filter.
export const VIEWS = [
  { id: 'all', params: {} },
  { id: 'attention', params: { vulnerabilities: 'high' }, count: (s) => s.with_critical + s.with_high },
  { id: 'critical', params: { vulnerabilities: 'critical' }, count: (s) => s.with_critical },
  { id: 'malware', params: { vulnerabilities: 'malware' }, count: (s) => s.with_malware },
  { id: 'review', params: { compliance: 'review,non-compliant' }, count: (s) => s.needs_review },
  { id: 'unscanned', params: { vulnerabilities: 'unscanned' }, count: (s) => s.unscanned },
  { id: 'failed', params: { vulnerabilities: 'failed' }, count: (s) => s.scan_failed },
  { id: 'hold', params: { legal_hold: 'true' }, count: (s) => s.on_legal_hold },
];

const FILTER_KEYS = ['search', 'type', 'compliance', 'vulnerabilities', 'legal_hold', 'sort_by', 'sort_order'];
const DEFAULTS = { view: 'all', page: 1, limit: 50, sort_by: 'uploaded_at', sort_order: 'desc' };

// readState reads the list state from URL parameters.
export const readState = (params) => {
  const state = { ...DEFAULTS };
  FILTER_KEYS.forEach((key) => {
    const value = params.get(key);
    if (value) state[key] = value;
  });
  const view = params.get('view');
  if (VIEWS.some((v) => v.id === view)) state.view = view;
  const page = parseInt(params.get('page'), 10);
  if (page > 0) state.page = page;
  const limit = parseInt(params.get('limit'), 10);
  if (PAGE_SIZES.includes(limit)) state.limit = limit;
  return state;
};

// requestParams turns list state into API parameters. A view's filter wins
// over the same filter chosen in the toolbar.
export const requestParams = (state, { withView = true } = {}) => {
  const params = {};
  FILTER_KEYS.forEach((key) => {
    if (state[key]) params[key] = state[key];
  });
  if (withView) Object.assign(params, VIEWS.find((v) => v.id === state.view)?.params);
  params.limit = state.limit;
  params.offset = (state.page - 1) * state.limit;
  return params;
};

export const useArtifactList = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const state = useMemo(() => readState(searchParams), [searchParams]);
  const [searchText, setSearchText] = useState(state.search || '');

  const [artifacts, setArtifacts] = useState([]);
  const [total, setTotal] = useState(0);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [reloadKey, setReloadKey] = useState(0);
  const loadedOnce = useRef(false);

  // update changes the URL; any filter change goes back to page 1.
  const update = useCallback((changes) => {
    setSearchParams((current) => {
      const next = new URLSearchParams(current);
      const resetsPage = Object.keys(changes).some((k) => k !== 'page');
      Object.entries(changes).forEach(([key, value]) => {
        if (value === undefined || value === null || value === '' || value === DEFAULTS[key] ||
            (key !== 'view' && value === 'all')) {
          next.delete(key);
        } else {
          next.set(key, String(value));
        }
      });
      if (resetsPage) next.delete('page');
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  // Debounce typing into the search box.
  useEffect(() => {
    const text = searchText.trim();
    if (text === (state.search || '')) return undefined;
    const timer = window.setTimeout(() => update({ search: text }), 300);
    return () => window.clearTimeout(timer);
  }, [searchText, state.search, update]);

  // Keep the box in step when the URL changes (back button, clear filters).
  useEffect(() => {
    setSearchText(state.search || '');
  }, [state.search]);

  const listKey = JSON.stringify(requestParams(state));
  const summaryKey = JSON.stringify(requestParams(state, { withView: false }));

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    ArtifactAPI.fetchArtifacts(JSON.parse(listKey), { signal: controller.signal })
      .then((data) => {
        setArtifacts(data.artifacts);
        setTotal(data.total);
        setError(null);
        loadedOnce.current = true;
      })
      .catch((err) => {
        if (err.name !== 'AbortError') setError(err.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [listKey, reloadKey]);

  useEffect(() => {
    const controller = new AbortController();
    ArtifactAPI.fetchArtifactSummary(JSON.parse(summaryKey), { signal: controller.signal })
      .then(setSummary)
      .catch((err) => {
        if (err.name !== 'AbortError') setSummary(null);
      });
    return () => controller.abort();
  }, [summaryKey, reloadKey]);

  // A page past the end (after deletes, or from an old link) moves to the last page.
  useEffect(() => {
    if (!loading && total > 0 && artifacts.length === 0 && state.page > 1) {
      update({ page: Math.max(1, Math.ceil(total / state.limit)) });
    }
  }, [loading, total, artifacts.length, state.page, state.limit, update]);

  const reload = useCallback(() => setReloadKey((k) => k + 1), []);
  const pageCount = Math.max(1, Math.ceil(total / state.limit));
  const hasFilters = FILTER_KEYS.some((k) => !['sort_by', 'sort_order'].includes(k) && state[k]) || state.view !== 'all';

  return {
    state,
    searchText,
    setSearchText,
    update,
    clearFilters: () => {
      setSearchText('');
      setSearchParams(new URLSearchParams(), { replace: true });
    },
    artifacts,
    total,
    summary,
    loading,
    initialLoading: loading && !loadedOnce.current,
    error,
    reload,
    pageCount,
    hasFilters,
    exportParams: requestParams(state),
  };
};
