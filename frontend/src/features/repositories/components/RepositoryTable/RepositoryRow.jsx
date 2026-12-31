import React from 'react';
import { Database, Eye, Copy, Trash2, HardDrive, Cloud, Network, Globe, Lock } from 'lucide-react';
import { Badge, StatusIndicator } from '../../../../components/common';
import { useTranslation } from '../../../../hooks/useTranslation';
import ZoneBadge from '../ZoneBadge';
import { isProxyRepository } from '../../utils/setupInstructions';

export const RepositoryRow = ({ repo, zone, onClick, onCopyName, onDelete, deleting = false }) => {
  const { t } = useTranslation('repositories');
  
  // Format the date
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

  // Determine repository storage type
  const getRepositoryInfo = () => {
    if (repo.cloud_provider || repo.cloud_region) {
      return {
        type: t('storageTypes.cloud'),
        icon: Cloud,
        color: 'text-purple-600 bg-purple-50',
        badge: `${repo.cloud_provider?.toUpperCase() || 'Cloud'} ${repo.cloud_region ? `• ${repo.cloud_region}` : ''}`,
        badgeColor: 'bg-purple-100 text-purple-700'
      };
    } else if (repo.remote_url) {
      return {
        type: t('storageTypes.remote'),
        icon: Network,
        color: 'text-blue-600 bg-blue-50',
        badge: new URL(repo.remote_url).hostname,
        badgeColor: 'bg-blue-100 text-blue-700'
      };
    } else {
      return {
        type: t('storageTypes.local'),
        icon: HardDrive,
        color: 'text-green-600 bg-green-50',
        badge: t('storageTypes.local'),
        badgeColor: 'bg-green-100 text-green-700'
      };
    }
  };

  const isProxy = isProxyRepository(repo);
  const repoInfo = getRepositoryInfo();
  const Icon = repoInfo.icon;

  return (
    <tr className="hover:bg-gray-50 transition cursor-pointer" onClick={onClick}>
      <td className="px-6 py-4 whitespace-nowrap">
        <div className="flex items-center space-x-3">
          <div className={`relative p-2 rounded-lg ${repoInfo.color}`}>
            <Icon className="w-4 h-4" />
            {/* Public access badge overlay */}
            {repo.public_access && (
              <div className="absolute -top-1 -right-1 p-0.5 bg-amber-500 rounded-full" title="Public Repository">
                <Globe className="w-2.5 h-2.5 text-white" />
              </div>
            )}
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="font-medium text-gray-900">{repo.name}</span>
              {repo.public_access && (
                <Lock className="w-3 h-3 text-amber-600" style={{ transform: 'rotate(180deg)' }} title="Public - Anyone can read" />
              )}
            </div>
            <div className="text-xs text-gray-500">{repoInfo.type}</div>
          </div>
        </div>
      </td>
      <td className="px-6 py-4 whitespace-nowrap">
        <div className="flex flex-col space-y-1">
          <Badge>{repo.type}</Badge>
          <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded ${repoInfo.badgeColor}`}>
            {repoInfo.badge}
          </span>
          <ZoneBadge zone={zone} />
          {/* Public Access Indicator */}
          {repo.public_access && (
            <span className="inline-flex items-center space-x-1 px-2 py-0.5 text-xs font-medium rounded bg-amber-100 text-amber-700">
              <Globe className="w-3 h-3" />
              <span>{t('storageTypes.public')}</span>
            </span>
          )}
        </div>
      </td>
      {/* A remote repository holds nothing of its own: its figures are what it
          pulled through the proxy cache (packages, not indexes or metadata). */}
      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-600" title={isProxy ? t('cachedStats.sizeHint') : undefined}>
        {repo.total_size || '0 B'}
        {isProxy && <div className="text-xs text-gray-400">{t('cachedStats.label')}</div>}
      </td>
      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-600" title={isProxy ? t('cachedStats.countHint') : undefined}>
        {(repo.artifact_count || 0).toLocaleString()}
        {isProxy && <div className="text-xs text-gray-400">{t('cachedStats.label')}</div>}
      </td>
      <td className="px-6 py-4 whitespace-nowrap">
        <StatusIndicator status={repo.status} />
      </td>
      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-600">{formatDate(repo.updated_at)}</td>
      <td className="px-6 py-4 whitespace-nowrap text-sm">
        <div className="flex space-x-2">
          <button
            type="button"
            className="p-1 hover:bg-gray-100 rounded transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            onClick={(e) => { e.stopPropagation(); onClick(); }}
            title={t('rowActions.open', { name: repo.name })}
            aria-label={t('rowActions.open', { name: repo.name })}
          >
            <Eye className="w-4 h-4 text-gray-600" />
          </button>
          <button
            type="button"
            className="p-1 hover:bg-gray-100 rounded transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            onClick={(e) => { e.stopPropagation(); onCopyName(repo); }}
            title={t('rowActions.copyName', { name: repo.name })}
            aria-label={t('rowActions.copyName', { name: repo.name })}
          >
            <Copy className="w-4 h-4 text-gray-600" />
          </button>
          {onDelete && (
            <button
              type="button"
              className="p-1 hover:bg-red-50 rounded transition disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500"
              onClick={(e) => { e.stopPropagation(); onDelete(repo); }}
              disabled={deleting}
              title={t('rowActions.delete', { name: repo.name })}
              aria-label={t('rowActions.delete', { name: repo.name })}
            >
              <Trash2 className="w-4 h-4 text-red-600" />
            </button>
          )}
        </div>
      </td>
    </tr>
  );
};
