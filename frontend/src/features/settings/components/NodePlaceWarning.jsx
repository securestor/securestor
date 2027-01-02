import React, { useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { useToast } from '../../../context/ToastContext';
import { useTranslation } from '../../../hooks/useTranslation';
import { confirmAction } from '../../../components/common/ConfirmDialog/confirmAction';
import { copiesService } from '../copiesService';

// NodePlaceWarning names active nodes whose copies do not protect anything:
// on the same disk as the original files, or in a server's temporary storage.
// If no other node is left it offers to stop copying and remove the copies.
export const NodePlaceWarning = ({ nodes, onChanged }) => {
  const { t } = useTranslation('replication');
  const { showError, showSuccess } = useToast();
  const [busy, setBusy] = useState(false);

  const active = nodes.filter((n) => n.isActive);
  const sameDisk = active.filter((n) => n.sameDisk);
  const temporary = active.filter((n) => n.temporary);
  if (sameDisk.length + temporary.length === 0) return null;
  const names = (list) => list.map((n) => n.name).join(', ');
  const onlyThese = sameDisk.length > 0 && sameDisk.length + temporary.length === active.length;

  const stop = async () => {
    if (!(await confirmAction({ action: 'delete', title: t('place.stopTitle'), message: t('place.stopMessage') }))) return;
    setBusy(true);
    try {
      await copiesService.setEnabled(false);
      await copiesService.recall();
      showSuccess(t('place.stopped'));
    } catch (err) {
      showError(err.message || t('copies.saveFailed'));
    } finally {
      setBusy(false);
      onChanged?.(); // also after an error: copying may be off already
    }
  };

  return (
    <div role="note" className="mb-4 flex gap-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-200">
      <AlertTriangle aria-hidden="true" className="h-5 w-5 flex-shrink-0" />
      <div className="space-y-2">
        {sameDisk.length > 0 && <p>{t('place.sameDisk', { names: names(sameDisk) })}</p>}
        {temporary.length > 0 && <p>{t('place.temporary', { names: names(temporary) })}</p>}
        {onlyThese && (
          <button type="button" disabled={busy} onClick={stop}
            className="rounded-lg border border-amber-400 px-3 py-1.5 font-medium hover:bg-amber-100 disabled:opacity-50 dark:hover:bg-amber-900/40">
            {t('place.stop')}
          </button>
        )}
      </div>
    </div>
  );
};

export default NodePlaceWarning;
