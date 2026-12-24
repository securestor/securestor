import React from 'react';
import { Hammer, Package } from 'lucide-react';
import { useDashboard } from '../../../context/DashboardContext/useDashboard';
import { useTranslation } from '../../../hooks/useTranslation';

const VIEWS = [
  { id: 'artifacts', icon: Package },
  { id: 'builds', icon: Hammer },
];

// ArtifactViews switches between the two lists behind the Artifacts menu item:
// the artifacts, and the builds that produced them. Each keeps its own URL.
export function ArtifactViews() {
  const { t } = useTranslation('artifacts');
  const { activeTab, setActiveTab } = useDashboard();
  return (
    <nav aria-label={t('views.label')} className="flex gap-1 border-b border-gray-200 bg-white px-4 md:px-6 dark:border-gray-700 dark:bg-gray-800">
      {VIEWS.map(({ id, icon: Icon }) => (
        <button key={id} type="button" onClick={() => setActiveTab(id)} aria-current={activeTab === id ? 'page' : undefined}
          className={`-mb-px inline-flex items-center gap-2 border-b-2 px-4 py-3 text-sm font-medium transition ${
            activeTab === id
              ? 'border-blue-600 text-blue-700 dark:text-blue-400'
              : 'border-transparent text-gray-600 hover:text-gray-900 dark:text-gray-300 dark:hover:text-white'
          }`}>
          <Icon className="h-4 w-4" aria-hidden="true" /> {t(`views.${id}`)}
        </button>
      ))}
    </nav>
  );
}

export default ArtifactViews;
