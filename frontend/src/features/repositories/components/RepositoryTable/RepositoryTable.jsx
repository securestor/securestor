import React, { useState, useEffect } from 'react';
import { Plus, HardDrive, Cloud, Network } from 'lucide-react';
import { RepositoryRow } from './RepositoryRow';
import { useDashboard } from '../../../../context/DashboardContext';
import { Card, CardHeader, CardContent } from '../../../../components/common';
import { CreateRepositoryModal } from '../../../../components/modals';
import { filterRepositories } from '../../utils';
import { useToast } from '../../../../context/ToastContext';
import { useTranslation } from '../../../../hooks/useTranslation';
import repositoryAPI from '../../../../services/api/repositoryAPI';
import { useCurrentUser } from '../../../../hooks/useCurrentUser';
import { ACCESS } from '../../../access/screenAccess';
import { confirmAction } from '../../../../components/common/ConfirmDialog/confirmAction';

export const RepositoryTable = () => {
  const { t } = useTranslation('repositories');
  const { 
    searchTerm, 
    setSelectedRepo, 
    repositories,
    repositoriesLoading: loading,
    repositoriesError: error,
    fetchRepositories,
    addRepository,
    removeRepository,
    refreshRepositories
  } = useDashboard();
  
  const [showCreateRepo, setShowCreateRepo] = useState(false);
  // Creating and deleting repositories: artifact admins and admins
  const { can } = useCurrentUser();
  const canManage = can(ACCESS.MANAGE_REPOSITORIES);
  const filteredRepos = filterRepositories(repositories, searchTerm);
  const { showDeleted, showSuccess, showError } = useToast();
  const [deletingId, setDeletingId] = useState(null);

  const handleCopyName = async (repo) => {
    try {
      await navigator.clipboard.writeText(repo.name);
      showSuccess(t('rowActions.copied'));
    } catch {
      showError(t('rowActions.copyFailed'));
    }
  };

  const handleDelete = async (repo) => {
    if (!(await confirmAction({ action: 'delete', title: t('rowActions.confirmDelete', { name: repo.name }), message: t('rowActions.confirmDeleteNote') }))) return;
    setDeletingId(repo.id);
    try {
      await repositoryAPI.deleteRepository(repo.id);
      removeRepository(repo.id);
      showDeleted(t('rowActions.deleted', { name: repo.name }));
    } catch (err) {
      showError(t('rowActions.deleteFailed', { name: repo.name, message: err.message }));
    } finally {
      setDeletingId(null);
    }
  };

  // Fetch repositories on mount
  useEffect(() => {
    fetchRepositories();
  }, [fetchRepositories]);

  const handleCreateRepository = async (response) => {
    
    // Add the new repository to state for immediate update
    if (response && response.repository) {
      addRepository(response.repository);
    }
    
    // Also refresh from server to ensure consistency
    await refreshRepositories();
    
    // Then show success message
    const repoName = response?.repository?.name || 'Repository';
    showSuccess(t('createSuccess', { name: repoName }));
  };

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-lg font-semibold text-gray-900">{t('title')}</h2>
              <div className="flex items-center space-x-4 mt-2">
                <div className="flex items-center space-x-1.5 text-xs text-gray-600">
                  <div className="p-1 rounded bg-green-50">
                    <HardDrive className="w-3 h-3 text-green-600" />
                  </div>
                  <span>{t('legend.local')}</span>
                </div>
                <div className="flex items-center space-x-1.5 text-xs text-gray-600">
                  <div className="p-1 rounded bg-blue-50">
                    <Network className="w-3 h-3 text-blue-600" />
                  </div>
                  <span>{t('legend.remoteProxy')}</span>
                </div>
                <div className="flex items-center space-x-1.5 text-xs text-gray-600">
                  <div className="p-1 rounded bg-purple-50">
                    <Cloud className="w-3 h-3 text-purple-600" />
                  </div>
                  <span>{t('legend.cloudStorage')}</span>
                </div>
              </div>
            </div>
            {canManage && (
              <button
                onClick={() => setShowCreateRepo(true)}
                className="flex items-center space-x-2 px-3 py-2 text-sm font-medium text-blue-600 hover:bg-blue-50 rounded-lg transition"
              >
                <Plus className="w-4 h-4" />
                <span>{t('addRepository')}</span>
              </button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {/* A list that is there stays while it is loaded again */}
          {loading && repositories.length === 0 ? (
            <div className="text-center py-12">
              <p className="text-gray-500">{t('loading')}</p>
            </div>
          ) : error ? (
            <div className="text-center py-12">
              <div className="mb-4">
                <p className="text-red-500 font-medium mb-2">{error}</p>
                {error.includes('Access denied') ? (
                  <p className="text-gray-600 text-sm">
                    You don't have permission to access this tenant's resources.
                  </p>
                ) : (
                  <p className="text-gray-600 text-sm">
                    There was a problem loading repositories.
                  </p>
                )}
              </div>
              {!error.includes('Access denied') && (
                <button
                  onClick={refreshRepositories}
                  className="inline-flex items-center space-x-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition"
                >
                  <span>{t('retry')}</span>
                </button>
              )}
            </div>
          ) : filteredRepos.length === 0 ? (
            <div className="text-center py-12">
              {searchTerm ? (
                <>
                  <p className="text-gray-500 mb-2">No repositories match "{searchTerm}"</p>
                  <p className="text-gray-400 text-sm">Try a different search term</p>
                </>
              ) : (
                <>
                  <div className="mb-4">
                    <HardDrive className="w-12 h-12 text-gray-300 mx-auto mb-3" />
                    {canManage ? (
                      <>
                        <p className="text-gray-700 font-medium mb-1">Welcome! Let's get started</p>
                        <p className="text-gray-500 text-sm mb-4">
                          Create your first repository to start managing artifacts
                        </p>
                      </>
                    ) : (
                      <>
                        <p className="text-gray-700 font-medium mb-1">{t('empty.noneVisibleTitle')}</p>
                        <p className="text-gray-500 text-sm mb-4">{t('empty.noneVisibleBody')}</p>
                      </>
                    )}
                  </div>
                  {canManage && (
                    <button
                      onClick={() => setShowCreateRepo(true)}
                      className="inline-flex items-center space-x-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 transition"
                    >
                      <Plus className="w-4 h-4" />
                      <span>Create Your First Repository</span>
                    </button>
                  )}
                </>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto" aria-busy={loading}>
              <table className="w-full">
                <thead className="bg-gray-50">
                  <tr>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Repository</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Type</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Size</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Artifacts</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Status</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Last Modified</th>
                    <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Actions</th>
                  </tr>
                </thead>
                <tbody className="bg-white divide-y divide-gray-200">
                  {filteredRepos.map(repo => (
                    <RepositoryRow
                      key={repo.id}
                      repo={repo}
                      onClick={() => setSelectedRepo(repo)}
                      onCopyName={handleCopyName}
                      onDelete={canManage ? handleDelete : undefined}
                      deleting={deletingId === repo.id}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <CreateRepositoryModal
        isOpen={showCreateRepo}
        onClose={() => setShowCreateRepo(false)}
        onSubmit={handleCreateRepository}
      />
    </>
  );
};