import React from 'react';
import { Cloud, HardDrive, Lock } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';

// ZoneBadge names the storage zone of a repository.
export const ZoneBadge = ({ zone }) => {
  const { t } = useTranslation('repositories');
  if (!zone) return null;
  const Icon = zone.remote ? Cloud : HardDrive;
  return (
    <span className={`inline-flex w-fit items-center gap-1 rounded px-2 py-0.5 text-xs font-medium ${zone.remote ? 'bg-purple-100 text-purple-700' : 'bg-green-100 text-green-700'}`}
      title={zone.confined ? t('zones.confined') : t('zones.badgeHint')}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {zone.name}
      {zone.confined && <><Lock className="h-3 w-3" aria-hidden="true" /><span className="sr-only">{t('zones.confined')}</span></>}
    </span>
  );
};

// zoneFacts describes a zone in one line.
export const zoneFacts = (t, zone) => [
  zone.remote ? t('zones.remote') : t('zones.disks'),
  zone.region,
  zone.encrypted && t('zones.encrypted'),
  zone.confined && t('zones.confined'),
].filter(Boolean).join(' · ');

export default ZoneBadge;
