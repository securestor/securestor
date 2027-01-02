import React, { useCallback } from 'react';
import { AlertTriangle, Bug, FileSignature, ShieldAlert, ShieldOff, UserCog, Bell, Rocket, Archive, HardDrive, CalendarClock } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { parseLink } from '../../services/api/notificationsAPI';

export const CATEGORY_ICONS = {
  vulnerabilities: Bug,
  exploited: ShieldAlert,
  signatures: FileSignature,
  downloads: ShieldOff,
  audit: AlertTriangle,
  account: UserCog,
  promotions: Rocket,
  retention: Archive,
  storage: HardDrive,
  support: CalendarClock,
};

// Severity shown as text next to an icon, never by colour alone.
export const SEVERITY_STYLES = {
  critical: 'bg-red-100 text-red-800',
  high: 'bg-orange-100 text-orange-800',
  medium: 'bg-yellow-100 text-yellow-800',
  low: 'bg-blue-100 text-blue-800',
  info: 'bg-gray-100 text-gray-700',
};

export function CategoryIcon({ category, className = 'h-5 w-5' }) {
  const Icon = CATEGORY_ICONS[category] || Bell;
  return <Icon className={className} aria-hidden="true" />;
}

export function SeverityBadge({ severity, t }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_STYLES[severity] || SEVERITY_STYLES.info}`}>
      {t(`notifications:severities.${severity}`, { defaultValue: severity })}
    </span>
  );
}

export function relativeTime(iso, t, now = Date.now()) {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '';
  const minutes = Math.floor((now - then) / 60000);
  if (minutes < 1) return t('notifications:time.justNow');
  if (minutes < 60) return t('notifications:time.minutes', { n: minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t('notifications:time.hours', { n: hours });
  const days = Math.floor(hours / 24);
  if (days < 7) return t('notifications:time.days', { n: days });
  return new Date(iso).toLocaleDateString();
}

// useOpenLink follows a notification's link inside the app. It returns null
// for a notification without one.
export function useOpenLink() {
  const { openArtifact, setActiveTab } = useDashboard();
  return useCallback((notification) => {
    const link = parseLink(notification?.link);
    if (!link) return false;
    if (link.kind === 'artifact') openArtifact(link.target);
    else setActiveTab(link.target, link.search);
    return true;
  }, [openArtifact, setActiveTab]);
}
