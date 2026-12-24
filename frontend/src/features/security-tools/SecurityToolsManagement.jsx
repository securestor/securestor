import React, { useCallback, useEffect, useState } from 'react';
import {
  Wrench,
  Activity,
  AlertCircle,
  TrendingUp,
  Clock,
  Shield,
} from 'lucide-react';
import { InstalledToolsTab } from './components/InstalledToolsTab';
import { WorkflowsTab } from './components/WorkflowsTab';
import { SettingsTab } from './components/SettingsTab';
import { securityToolsService } from './services/securityToolsService';
import { workflowService } from './services/workflowService';

const TABS = [
  { id: 'installed', label: 'Installed Tools', icon: Wrench },
  { id: 'workflows', label: 'Scan Workflows', icon: Activity },
  { id: 'settings', label: 'Settings', icon: Shield }
];

export const SecurityToolsManagement = () => {
  const [activeTab, setActiveTab] = useState('installed');
  const [loading, setLoading] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState(null);
  const [tools, setTools] = useState([]);
  const [workflows, setWorkflows] = useState([]);
  const [systemWorkflows, setSystemWorkflows] = useState([]);
  const [summary, setSummary] = useState({});

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      const [toolData, workflowList] = await Promise.all([
        securityToolsService.list(),
        workflowService.list()
      ]);

      setTools(toolData.tools);
      setSummary(toolData.summary);
      setWorkflows(workflowList.workflows);
      setSystemWorkflows(workflowList.system);
      setLoaded(true);
      setLoading(false);
    } catch (err) {
      setError(err.message || 'Failed to load data');
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
    // Refresh data every 30 seconds
    const interval = setInterval(loadData, 30000);
    return () => clearInterval(interval);
  }, [loadData]);

  const ready = tools.filter((t) => t.status !== 'missing').length;
  const enabledWorkflows = workflows.filter((w) => w.enabled).length;

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header */}
      <div className="bg-white border-b border-gray-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-3xl font-bold text-gray-900 flex items-center gap-3">
                <Wrench className="w-8 h-8 text-blue-600" />
                Security Tools & Workflow Management
              </h1>
              <p className="mt-2 text-sm text-gray-600">
                The scanners on this server, and the workflows that decide when they run
              </p>
            </div>
            <button
              onClick={loadData}
              disabled={loading}
              className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
            >
              <Activity className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>

          {/* Stats Overview */}
          <div className="mt-6 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              icon={Wrench}
              label="Scanners"
              value={tools.length}
              subtitle={`${ready} installed`}
              color="blue"
            />
            <StatCard
              icon={Activity}
              label="Workflows"
              value={workflows.length}
              subtitle={`${enabledWorkflows} enabled · ${systemWorkflows.length} built-in`}
              color="green"
            />
            <StatCard
              icon={TrendingUp}
              label="Scans, last 24 hours"
              value={summary.scans_24h ?? 0}
              subtitle={`${summary.scans_30d ?? 0} in the last 30 days`}
              color="purple"
            />
            <StatCard
              icon={Clock}
              label="Avg Scan Time"
              value={summary.avg_scan_seconds == null ? '–' : `${summary.avg_scan_seconds}s`}
              subtitle="Per completed scan, last 30 days"
              color="orange"
            />
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="bg-white border-b border-gray-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <nav className="flex space-x-8" aria-label="Tabs">
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`
                    py-4 px-1 border-b-2 font-medium text-sm flex items-center gap-2 transition-colors
                    ${isActive
                      ? 'border-blue-500 text-blue-600'
                      : 'border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300'
                    }
                  `}
                >
                  <Icon className="w-5 h-5" />
                  {tab.label}
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* Content */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {error && (
          <div className="mb-6 bg-red-50 border border-red-200 rounded-lg p-4 flex items-start gap-3">
            <AlertCircle className="w-5 h-5 text-red-600 flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-medium text-red-800">Error Loading Data</h3>
              <p className="mt-1 text-sm text-red-700">{error}</p>
            </div>
          </div>
        )}

        {loading && !loaded ? (
          <div className="flex items-center justify-center h-64">
            <div className="text-center">
              <Activity className="w-12 h-12 text-blue-600 animate-spin mx-auto mb-4" />
              <p className="text-gray-600">Loading security tools data...</p>
            </div>
          </div>
        ) : (
          <>
            {activeTab === 'installed' && (
              <InstalledToolsTab tools={tools} />
            )}
            {activeTab === 'workflows' && (
              <WorkflowsTab
                workflows={workflows}
                system={systemWorkflows}
                onRefresh={loadData}
              />
            )}
            {activeTab === 'settings' && (
              <SettingsTab />
            )}
          </>
        )}
      </div>
    </div>
  );
};

const StatCard = ({ icon: Icon, label, value, subtitle, color }) => {
  const colorClasses = {
    blue: 'bg-blue-50 text-blue-600',
    green: 'bg-green-50 text-green-600',
    purple: 'bg-purple-50 text-purple-600',
    orange: 'bg-orange-50 text-orange-600'
  };

  return (
    <div className="bg-white rounded-lg border border-gray-200 p-4">
      <div className="flex items-center justify-between">
        <div className="flex-1">
          <p className="text-sm font-medium text-gray-600">{label}</p>
          <p className="mt-2 text-3xl font-bold text-gray-900">{value}</p>
          <p className="mt-1 text-xs text-gray-500">{subtitle}</p>
        </div>
        <div className={`p-3 rounded-lg ${colorClasses[color]}`}>
          <Icon className="w-6 h-6" />
        </div>
      </div>
    </div>
  );
};

export default SecurityToolsManagement;
