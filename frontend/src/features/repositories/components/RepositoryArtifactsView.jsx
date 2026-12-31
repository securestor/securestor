import React, { useState, useEffect, useCallback, useRef } from 'react';
import { 
  ArrowLeft, 
  Search, 
  Filter, 
  Download, 
  Shield, 
  AlertTriangle, 
  CheckCircle,
  XCircle,
  Clock,
  Eye,
  SortAsc,
  SortDesc,
  Wifi,
  WifiOff,
  HardDrive,
  Cloud,
  Network,
  Upload,
  Trash2
} from 'lucide-react';
import { Card, CardHeader, CardContent, Badge } from '../../../components/common';
import ArtifactDetailsPanel from '../../artifacts/components/ArtifactDetailsPanel';
import { useToast } from '../../../context/ToastContext';
import repositoryArtifactsAPI, { downloadErrorMessage } from '../../../services/api/repositoryArtifactsAPI';
import { saveDownload } from '../../../utils/saveDownload';
import { useArtifactUpdates, useScanUpdates } from '../../../hooks/useRealtime';
import { useTranslation } from '../../../hooks/useTranslation';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { useSearchParams } from 'react-router-dom';
import { DeployArtifactModal } from '../../../components/modals/DeployArtifactModal';
import RepositorySetupPanel from './RepositorySetupPanel';
import RepositoryTrustPolicyPanel from './RepositoryTrustPolicyPanel';
import RepositoryCopiesPanel from './RepositoryCopiesPanel';
import RepositoryZonePanel from './RepositoryZonePanel';
import RepositoryAccessPanel from './RepositoryAccessPanel';
import { useCurrentUser } from '../../../hooks/useCurrentUser';
import { ACCESS } from '../../access/screenAccess';
import { shortLabel } from '../../../utils/shorten';
import logger from '../../../utils/logger';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';

export const RepositoryArtifactsView = ({ repository, onBack }) => {
  const { t } = useTranslation('repositories');
  // Uploading, scanning and deleting: developers and up (viewers and auditors read)
  const { can } = useCurrentUser();
  const canContribute = can(ACCESS.CONTRIBUTE);
  const [artifacts, setArtifacts] = useState([]);
  const [selectedArtifactId, setSelectedArtifactId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [stats, setStats] = useState(null);
  const [pagination, setPagination] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filters, setFilters] = useState({
    page: 1,
    limit: 10,
    search: '',
    sortBy: 'uploaded_at',
    sortOrder: 'desc',
    type: '',
    complianceStatus: ''
  });
  const { showDeleted, showSuccess, showError, showInfo } = useToast();
  const { openArtifact } = useDashboard();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedView = searchParams.get('view');
  const view = ['setup', 'trust', 'access', 'storage', 'copies'].includes(requestedView) ? requestedView : 'artifacts';
  const [showDeploy, setShowDeploy] = useState(false);
  const selectView = (next) => {
    const params = new URLSearchParams(searchParams);
    if (next === 'artifacts') params.delete('view'); else params.set('view', next);
    setSearchParams(params, { replace: true });
  };
  const selectedArtifact = artifacts.find(
    artifact => String(artifact.id) === String(selectedArtifactId)
  );

  // Fetch repository artifacts. The list stays usable meanwhile, so a second
  // request can start before the first one is answered: only the latest counts.
  const latestRequest = useRef(0);
  const fetchArtifacts = useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      setLoading(true);
      setError(null);
      const response = await repositoryArtifactsAPI.getRepositoryArtifacts(repository.id, filters);
      if (request !== latestRequest.current) return;
      setArtifacts(response.artifacts || []);
      setStats(response.stats || {});
      setPagination(response.pagination || {});
    } catch (err) {
      if (request !== latestRequest.current) return;
      logger.error('Failed to fetch repository artifacts:', err);
      setError(err.message);
    } finally {
      if (request === latestRequest.current) setLoading(false);
    }
  }, [repository.id, filters]);

  useEffect(() => {
    fetchArtifacts();
  }, [fetchArtifacts]);

  const deletedHere = useRef(new Set());
  // Real-time artifact updates
  const artifactConnection = useArtifactUpdates(useCallback((data, event) => {

    // Check if the update is for this repository
    if (data?.repository_id !== repository.id && data?.data?.repository_id !== repository.id) {
      return;
    }

    switch (event) {
      case 'artifact.uploaded':
        showSuccess(t('artifactsView.messages.uploaded', { name: data.name || 'Unknown' }));
        fetchArtifacts();
        break;
      
      case 'artifact.updated':
        // Update specific artifact in the list
        setArtifacts(prev => prev.map(artifact => 
          artifact.id === data.artifact_id || artifact.id === data.id
            ? { ...artifact, ...data }
            : artifact
        ));
        break;
      
      case 'artifact.deleted':
        setArtifacts(prev => prev.filter(artifact => 
          artifact.id !== data.artifact_id && artifact.id !== data.id
        ));
        // Whoever deleted it here was told already
        if (!deletedHere.current.has(data.artifact_id || data.id)) showDeleted(t('artifactsView.messages.deleted', { name: data.name || 'Unknown' }));
        break;
      
      case 'artifact.scan.started':
        setArtifacts(prev => prev.map(artifact => 
          artifact.id === data.artifact_id || artifact.id === data.id
            ? { ...artifact, scan_status: 'running' }
            : artifact
        ));
        break;
      
      case 'artifact.scan.progress':
        setArtifacts(prev => prev.map(artifact => 
          artifact.id === data.artifact_id || artifact.id === data.id
            ? { ...artifact, scan_progress: data.progress }
            : artifact
        ));
        break;
      
      case 'artifact.scan.completed':
        setArtifacts(prev => prev.map(artifact => 
          artifact.id === data.artifact_id || artifact.id === data.id
            ? { 
                ...artifact, 
                scan_status: 'completed',
                vulnerabilities: data.vulnerabilities,
                compliance: data.compliance,
                security_score: data.security_score
              }
            : artifact
        ));
        showSuccess(`Scan completed for artifact: ${data.artifact_name || 'Unknown'}`);
        break;
      
      case 'artifact.scan.failed':
        setArtifacts(prev => prev.map(artifact => 
          artifact.id === data.artifact_id || artifact.id === data.id
            ? { ...artifact, scan_status: 'failed' }
            : artifact
        ));
        showError(`Scan failed for artifact: ${data.artifact_name || 'Unknown'}`);
        break;
      
      default:
        // Refresh for unknown events
        fetchArtifacts();
    }
  }, [repository.id, fetchArtifacts, showSuccess, showError]));

  // Real-time scan updates
  useScanUpdates(useCallback((data, event) => {
    
    // Update artifact scan status in real-time
    if (data?.artifact_id) {
      setArtifacts(prev => prev.map(artifact => {
        if (artifact.id === data.artifact_id) {
          switch (event) {
            case 'scan.started':
              return { ...artifact, scan_status: 'running', scan_progress: 0 };
            case 'scan.progress':
              return { ...artifact, scan_progress: data.progress };
            case 'scan.completed':
              return { 
                ...artifact, 
                scan_status: 'completed',
                scan_progress: 100,
                vulnerabilities: data.results?.vulnerabilities,
                compliance: data.results?.compliance
              };
            case 'scan.failed':
              return { ...artifact, scan_status: 'failed', scan_progress: 0 };
            default:
              return artifact;
          }
        }
        return artifact;
      }));
    }
  }, []));

  const handleSearchChange = (e) => {
    const search = e.target.value;
    setFilters(prev => ({ ...prev, search, page: 1 }));
  };

  const handleFilterChange = (key, value) => {
    setFilters(prev => ({ ...prev, [key]: value, page: 1 }));
  };

  const handleSort = (sortBy) => {
    const sortOrder = filters.sortBy === sortBy && filters.sortOrder === 'asc' ? 'desc' : 'asc';
    setFilters(prev => ({ ...prev, sortBy, sortOrder }));
  };

  const handlePageChange = (page) => {
    setFilters(prev => ({ ...prev, page }));
  };

  const handleDownload = async (artifact) => {
    try {
      const response = await repositoryArtifactsAPI.downloadArtifact(artifact.id);
      await saveDownload(response, `${artifact.name}-${artifact.version}`);
      showSuccess(t('artifactsView.messages.downloadSuccess'));
    } catch (err) {
      showError(downloadErrorMessage(err, t('artifactsView.messages.downloadFailed')));
    }
  };

  const handleScan = async (artifact) => {
    try {
      await repositoryArtifactsAPI.scanArtifact(artifact.id);
      showSuccess(`Security scan initiated for ${artifact.name}`);
      // Refresh the artifacts to get updated scan status
      fetchArtifacts();
    } catch (err) {
      if (err.status === 409) {
        // A scan is already running (a push starts one): not a failure
        showInfo(err.message);
        fetchArtifacts();
        return;
      }
      showError(`Failed to start scan: ${err.message}`);
    }
  };

  const handleDelete = async (artifact) => {
    // A version named by its digest can be one platform of a tagged image
    const question = /^sha256:/.test(artifact.version) ? 'artifactsView.deletePartConfirm' : 'artifactsView.deleteConfirm';
    if (!(await confirmAction({ action: 'delete', title: t(question, { name: artifact.name, version: artifact.version }), message: t(`${question}Note`) }))) return;
    setDeletingId(artifact.id);
    try {
      deletedHere.current.add(artifact.id);
      await repositoryArtifactsAPI.deleteArtifact(artifact.id);
      showDeleted(t('artifactsView.messages.deleteSuccess', { name: `${artifact.name}:${artifact.version}` }));
      setSelectedArtifactId(null);
      if (artifacts.length === 1 && filters.page > 1) handlePageChange(filters.page - 1); // the page is empty now
      else fetchArtifacts();
    } catch (err) {
      deletedHere.current.delete(artifact.id);
      showError(`${t('artifactsView.messages.deleteFailed')}: ${err.message}`);
    } finally {
      setDeletingId(null);
    }
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    const date = new Date(dateString);
    return date.toLocaleDateString('en-US', { 
      year: 'numeric', 
      month: 'short', 
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const getComplianceStatusIcon = (status) => {
    switch (status) {
      case 'compliant':
        return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'non-compliant':
        return <XCircle className="w-4 h-4 text-red-500" />;
      case 'review':
        return <Clock className="w-4 h-4 text-yellow-500" />;
      default:
        return <Clock className="w-4 h-4 text-gray-400" />;
    }
  };

  const getComplianceStatusColor = (status) => {
    switch (status) {
      case 'compliant':
        return 'bg-green-100 text-green-800';
      case 'non-compliant':
        return 'bg-red-100 text-red-800';
      case 'review':
        return 'bg-yellow-100 text-yellow-800';
      default:
        return 'bg-gray-100 text-gray-800';
    }
  };

  const getVulnerabilityBadge = (vulnerabilities) => {
    if (!vulnerabilities) return null;
    
    const { critical, high, medium, low } = vulnerabilities;
    const total = critical + high + medium + low;
    
    if (critical > 0) {
      return <Badge className="bg-red-600 text-white">Critical: {critical}</Badge>;
    } else if (high > 0) {
      return <Badge className="bg-orange-500 text-white">High: {high}</Badge>;
    } else if (medium > 0) {
      return <Badge className="bg-yellow-500 text-white">Medium: {medium}</Badge>;
    } else if (low > 0) {
      return <Badge className="bg-blue-500 text-white">Low: {low}</Badge>;
    } else if (total === 0) {
      return <Badge className="bg-green-500 text-white">Clean</Badge>;
    }
    
    return null;
  };

  // Only the first time: later the screen stays while the list is loaded again
  if (loading && stats === null) {
    return (
      <div className="text-center py-12">
        <p className="text-gray-500">{t('artifactsView.loading')}</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="text-center py-12">
        <p className="text-red-500 mb-4">{t('artifactsView.error')}: {error}</p>
        <button
          onClick={fetchArtifacts}
          className="inline-flex items-center space-x-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition"
        >
          <span>{t('retry')}</span>
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header with back button and repository info */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-4">
          <button
            onClick={onBack}
            className="flex items-center space-x-2 px-3 py-2 text-gray-600 hover:text-gray-900 hover:bg-gray-100 rounded-lg transition"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>{t('artifactsView.backToRepositories')}</span>
          </button>
          <div>
            <div className="flex items-center space-x-3">
              <h1 className="text-2xl font-bold text-gray-900">{repository.name}</h1>
              {repository.cloud_provider && (
                <span className="inline-flex items-center px-2.5 py-1 text-sm font-medium rounded-lg bg-purple-100 text-purple-700">
                  <Cloud className="w-4 h-4 mr-1.5" />
                  {repository.cloud_provider.toUpperCase()}
                  {repository.cloud_region && ` • ${repository.cloud_region}`}
                </span>
              )}
              {repository.remote_url && !repository.cloud_provider && (
                <span className="inline-flex items-center px-2.5 py-1 text-sm font-medium rounded-lg bg-blue-100 text-blue-700">
                  <Network className="w-4 h-4 mr-1.5" />
                  Proxy: {new URL(repository.remote_url).hostname}
                </span>
              )}
              {!repository.cloud_provider && !repository.remote_url && (
                <span className="inline-flex items-center px-2.5 py-1 text-sm font-medium rounded-lg bg-green-100 text-green-700">
                  <HardDrive className="w-4 h-4 mr-1.5" />
                  {t('storageTypes.local')}
                </span>
              )}
            </div>
            <p className="text-sm text-gray-600 mt-1">{repository.description || 'No description'}</p>
          </div>
        </div>
        <div className="flex items-center space-x-3">
          {/* Real-time connection indicator */}
          <div className="flex items-center space-x-2 px-3 py-1.5 rounded-lg bg-gray-50 border border-gray-200">
            {artifactConnection.isConnected ? (
              <>
                <Wifi className="w-4 h-4 text-green-500" />
                <span className="text-xs text-green-700 font-medium">Live Updates</span>
                <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse"></div>
              </>
            ) : (
              <>
                <WifiOff className="w-4 h-4 text-gray-400" />
                <span className="text-xs text-gray-500">Offline</span>
              </>
            )}
          </div>
          {canContribute && (
            <button
              type="button"
              onClick={() => setShowDeploy(true)}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white hover:bg-blue-700"
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              {t('artifactsView.upload')}
            </button>
          )}
          <Badge className={`${repository.type === 'docker' ? 'bg-blue-100 text-blue-800' : 
            repository.type === 'maven' ? 'bg-orange-100 text-orange-800' :
            repository.type === 'npm' ? 'bg-red-100 text-red-800' : 
            'bg-gray-100 text-gray-800'}`}>
            {repository.type.toUpperCase()}
          </Badge>
        </div>
      </div>

      <div role="tablist" aria-label={t('artifactsView.sections')} className="flex gap-1 border-b border-gray-200">
        {[
          { id: 'artifacts', label: t('artifactsView.tabs.artifacts') },
          { id: 'setup', label: t('artifactsView.tabs.setup') },
          { id: 'trust', label: t('artifactsView.tabs.trust') },
          { id: 'access', label: t('artifactsView.tabs.access') },
          { id: 'storage', label: t('artifactsView.tabs.storage') },
          { id: 'copies', label: t('artifactsView.tabs.copies') },
        ].map(tab => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={view === tab.id}
            onClick={() => selectView(tab.id)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium transition ${
              view === tab.id ? 'border-blue-600 text-blue-700' : 'border-transparent text-gray-600 hover:text-gray-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {view === 'setup' && (
        <RepositorySetupPanel repository={repository} onUpload={canContribute ? () => setShowDeploy(true) : undefined} />
      )}
      {view === 'trust' && <RepositoryTrustPolicyPanel repository={repository} />}
      {view === 'access' && <RepositoryAccessPanel repository={repository} />}
      {view === 'storage' && <RepositoryZonePanel key={repository.id} repository={repository} />}
      {view === 'copies' && <RepositoryCopiesPanel repository={repository} />}
      {view === 'artifacts' && (
      <>
      {/* Repository Statistics */}
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center">
                <div className="flex-1">
                  <p className="text-sm font-medium text-gray-600">{t('artifactsView.stats.total')}</p>
                  <p className="text-2xl font-bold text-gray-900">{stats.totalArtifacts || 0}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center">
                <div className="flex-1">
                  <p className="text-sm font-medium text-gray-600">{t('artifactsView.stats.size')}</p>
                  <p className="text-2xl font-bold text-gray-900">{stats.totalStorageHuman || '0 B'}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center">
                <div className="flex-1">
                  <p className="text-sm font-medium text-gray-600">Recent Uploads</p>
                  <p className="text-2xl font-bold text-gray-900">{stats.recentUploads || 0}</p>
                  <p className="text-xs text-gray-500">Last 24 hours</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center">
                <div className="flex-1">
                  <p className="text-sm font-medium text-gray-600">Compliance</p>
                  {stats.complianceStats && (
                    <div className="mt-2 space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-green-600">Compliant: {stats.complianceStats.compliant || 0}</span>
                        <span className="text-red-600">Issues: {stats.complianceStats.nonCompliant || 0}</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Filters and Search */}
      <Card>
        <CardContent className="p-6">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between space-y-4 lg:space-y-0 lg:space-x-4">
            {/* Search */}
            <div className="flex-1 max-w-md">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-4 h-4" />
                <input
                  type="text"
                  placeholder="Search artifacts..."
                  value={filters.search}
                  onChange={handleSearchChange}
                  className="w-full pl-10 pr-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>
            </div>
            
            {/* Filters */}
            <div className="flex items-center space-x-4">
              <select
                value={filters.type}
                onChange={(e) => handleFilterChange('type', e.target.value)}
                className="px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
              >
                <option value="">All Types</option>
                <option value="docker">Docker</option>
                <option value="maven">Maven</option>
                <option value="npm">NPM</option>
                <option value="pypi">PyPI</option>
                <option value="nuget">NuGet</option>
                <option value="go">Go</option>
                <option value="cargo">Cargo</option>
                <option value="apt">APT</option>
                <option value="rpm">RPM</option>
                <option value="conan">Conan</option>
                <option value="terraform">Terraform</option>
                <option value="helm">Helm</option>
                <option value="generic">Generic</option>
              </select>
              
              <select
                value={filters.complianceStatus}
                onChange={(e) => handleFilterChange('complianceStatus', e.target.value)}
                className="px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
              >
                <option value="">All Compliance</option>
                <option value="compliant">Compliant</option>
                <option value="non-compliant">Non-Compliant</option>
                <option value="review">Under Review</option>
                <option value="pending">Pending</option>
              </select>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Repository inventory and selected artifact details */}
      <div className={`grid items-start gap-6 ${selectedArtifact ? 'xl:grid-cols-[minmax(0,1.8fr)_minmax(320px,0.8fr)]' : ''}`}>
      <Card>
        <CardContent className="p-0">
          {loading && artifacts.length === 0 ? (
            <p className="text-center py-12 text-gray-500">{t('artifactsView.loading')}</p>
          ) : artifacts.length === 0 ? (
            <div className="text-center py-12">
              <p className="text-gray-500">{t('artifactsView.emptyTitle')}</p>
              <button
                type="button"
                onClick={() => selectView('setup')}
                className="mt-3 text-sm font-medium text-blue-700 hover:underline"
              >
                {t('artifactsView.emptyAction')}
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto" aria-busy={loading}>
              <table className="w-full">
                <thead className="bg-gray-50">
                  <tr>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      <button
                        onClick={() => handleSort('name')}
                        className="flex items-center space-x-1 hover:text-gray-700"
                      >
                        <span>Artifact</span>
                        {filters.sortBy === 'name' && (
                          filters.sortOrder === 'asc' ? <SortAsc className="w-3 h-3" /> : <SortDesc className="w-3 h-3" />
                        )}
                      </button>
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Version</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      <button
                        onClick={() => handleSort('size')}
                        className="flex items-center space-x-1 hover:text-gray-700"
                      >
                        <span>Size</span>
                        {filters.sortBy === 'size' && (
                          filters.sortOrder === 'asc' ? <SortAsc className="w-3 h-3" /> : <SortDesc className="w-3 h-3" />
                        )}
                      </button>
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Compliance</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Security</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                      <button
                        onClick={() => handleSort('uploaded_at')}
                        className="flex items-center space-x-1 hover:text-gray-700"
                      >
                        <span>Uploaded</span>
                        {filters.sortBy === 'uploaded_at' && (
                          filters.sortOrder === 'asc' ? <SortAsc className="w-3 h-3" /> : <SortDesc className="w-3 h-3" />
                        )}
                      </button>
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Actions</th>
                  </tr>
                </thead>
                <tbody className="bg-white divide-y divide-gray-200">
                  {artifacts.map((artifact) => (
                    <tr
                      key={artifact.id}
                      className={`transition hover:bg-gray-50 ${
                        String(selectedArtifactId) === String(artifact.id) ? 'bg-blue-50' : ''
                      }`}
                    >
                      <td className="px-6 py-4 whitespace-nowrap">
                        <div className="max-w-[20rem]">
                          <button
                            type="button"
                            onClick={() => setSelectedArtifactId(artifact.id)}
                            title={artifact.name}
                            className="block max-w-full truncate rounded-sm text-left font-medium text-gray-900 hover:text-blue-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                            aria-label={t('artifactsView.viewDetails', {
                              name: artifact.name,
                              version: artifact.version
                            })}
                            aria-pressed={String(selectedArtifactId) === String(artifact.id)}
                          >
                            {artifact.name}
                          </button>
                          <div className="text-sm text-gray-500">
                            <Badge className="mr-2">{artifact.type}</Badge>
                            {artifact.metadata?.oci_model && <Badge className="mr-2">{t('artifactsView.aiModel')}</Badge>}
                            {artifact.downloads > 0 && (
                              <span>{artifact.downloads} downloads</span>
                            )}
                          </div>
                        </div>
                      </td>
                      <td className="max-w-[14rem] truncate px-6 py-4 text-sm text-gray-900" title={artifact.version}>
                        {artifact.version}
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-600">
                        {artifact.size_formatted}
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        {artifact.compliance && (
                          <div className="flex items-center space-x-2">
                            {getComplianceStatusIcon(artifact.compliance.status)}
                            <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${getComplianceStatusColor(artifact.compliance.status)}`}>
                              {artifact.compliance.status}
                            </span>
                            {artifact.compliance.score && (
                              <span className="text-sm text-gray-500">({artifact.compliance.score}%)</span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        {artifact.vulnerabilities ? (
                          <button
                            type="button"
                            onClick={() => openArtifact(artifact.id, repository.name, 'findings')}
                            className="rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                            aria-label={t('artifactsView.openPage')}
                            title={t('artifactsView.openPage')}
                          >
                            {getVulnerabilityBadge(artifact.vulnerabilities)}
                          </button>
                        ) : getVulnerabilityBadge(artifact.vulnerabilities)}
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-600">
                        <div>
                          <div>{formatDate(artifact.uploaded_at)}</div>
                          <div className="text-xs text-gray-500">by {artifact.uploaded_by}</div>
                        </div>
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm">
                        <div className="flex items-center space-x-2">
                          <button
                            onClick={() => handleDownload(artifact)}
                            className="p-1 hover:bg-gray-100 rounded transition"
                            title="Download"
                          >
                            <Download className="w-4 h-4 text-gray-600" />
                          </button>
                          {canContribute && (
                            <button
                              onClick={() => handleScan(artifact)}
                              className="p-1 hover:bg-gray-100 rounded transition"
                              title="Security Scan"
                            >
                              <Shield className="w-4 h-4 text-gray-600" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setSelectedArtifactId(artifact.id)}
                            className="p-1 hover:bg-gray-100 rounded transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                            title={t('artifactsView.viewDetails', {
                              name: artifact.name,
                              version: artifact.version
                            })}
                            aria-label={t('artifactsView.viewDetails', {
                              name: artifact.name,
                              version: artifact.version
                            })}
                          >
                            <Eye className="w-4 h-4 text-gray-600" />
                          </button>
                          {canContribute && (
                            <button
                              type="button"
                              onClick={() => handleDelete(artifact)}
                              disabled={deletingId === artifact.id}
                              className="p-1 hover:bg-red-50 rounded transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500 disabled:opacity-50"
                              title={t('artifactsView.delete')}
                              aria-label={t('artifactsView.deleteLabel', { name: artifact.name, version: artifact.version })}
                            >
                              <Trash2 className="w-4 h-4 text-red-600" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
      {selectedArtifact && (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <h2 className="break-words text-base font-semibold text-gray-900" title={`${selectedArtifact.name}:${selectedArtifact.version}`}>
                  {shortLabel(selectedArtifact.name, selectedArtifact.version)}
                </h2>
                <p className="text-sm text-gray-500">{repository.name}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedArtifactId(null)}
                className="shrink-0 rounded px-2 py-1 text-sm text-gray-600 hover:bg-gray-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                aria-label={t('artifactsView.closeDetails')}
              >
                {t('artifactsView.closeDetails')}
              </button>
            </div>
          </CardHeader>
          <CardContent className="p-6">
            <ArtifactDetailsPanel artifact={selectedArtifact}>
              <button
                type="button"
                onClick={() => openArtifact(selectedArtifact.id, repository.name)}
                className="mb-2 w-full rounded-lg bg-gray-900 px-3 py-2 text-sm font-medium text-white transition hover:bg-gray-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
              >
                {t('artifactsView.openPage')}
              </button>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => handleDownload(selectedArtifact)}
                  className="rounded-lg bg-blue-600 px-3 py-2 text-sm font-medium text-white transition hover:bg-blue-700"
                >
                  {t('artifactsView.download')}
                </button>
                {canContribute && (
                  <button
                    type="button"
                    onClick={() => handleScan(selectedArtifact)}
                    className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-sm font-medium text-blue-700 transition hover:bg-blue-100"
                  >
                    {t('artifactsView.scan')}
                  </button>
                )}
              </div>
              {canContribute && (
                <button
                  type="button"
                  onClick={() => handleDelete(selectedArtifact)}
                  disabled={deletingId === selectedArtifact.id}
                  className="mt-2 inline-flex w-full items-center justify-center gap-2 rounded-lg border border-red-200 px-3 py-2 text-sm font-medium text-red-700 transition hover:bg-red-50 disabled:opacity-50"
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" /> {t('artifactsView.delete')}
                </button>
              )}
            </ArtifactDetailsPanel>
          </CardContent>
        </Card>
      )}
      </div>

      {/* Pagination */}
      {pagination.totalPages > 1 && (
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div className="text-sm text-gray-600">
                Showing {((pagination.page - 1) * pagination.limit) + 1} to {Math.min(pagination.page * pagination.limit, pagination.total)} of {pagination.total} artifacts
              </div>
              <div className="flex items-center space-x-2">
                <button
                  onClick={() => handlePageChange(pagination.page - 1)}
                  disabled={!pagination.hasPrev}
                  className="px-3 py-1 text-sm border border-gray-300 rounded hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  Previous
                </button>
                
                {/* Page numbers */}
                {Array.from({ length: Math.min(5, pagination.totalPages) }, (_, i) => {
                  const pageNum = Math.max(1, pagination.page - 2) + i;
                  if (pageNum > pagination.totalPages) return null;
                  
                  return (
                    <button
                      key={pageNum}
                      onClick={() => handlePageChange(pageNum)}
                      className={`px-3 py-1 text-sm border rounded ${
                        pageNum === pagination.page
                          ? 'bg-blue-500 text-white border-blue-500'
                          : 'border-gray-300 hover:bg-gray-50'
                      }`}
                    >
                      {pageNum}
                    </button>
                  );
                })}
                
                <button
                  onClick={() => handlePageChange(pagination.page + 1)}
                  disabled={!pagination.hasNext}
                  className="px-3 py-1 text-sm border border-gray-300 rounded hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  Next
                </button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
      </>
      )}

      <DeployArtifactModal
        isOpen={showDeploy}
        onClose={() => setShowDeploy(false)}
        defaultRepositoryId={repository.id}
        defaultRepository={repository}
        onSubmit={fetchArtifacts}
      />
    </div>
  );
};
