import React, { useEffect, useState } from 'react';
import { ShieldOff, X } from 'lucide-react';
import { useTranslation } from '../../../../hooks/useTranslation';
import {
  findingsService,
  waiverExpiry,
  waiverErrorKey,
  WAIVER_DURATIONS,
  MIN_REASON_LENGTH,
  VEX_JUSTIFICATIONS,
} from '../../services/findingsService';

// WaiverDialog accepts the risk of one vulnerability, for one artifact
// version, every artifact in its repository, or the whole organization. A
// waiver needs a reason and an end date: the finding stops counting against
// the download policy until then, and comes back by itself afterwards.
//
// target: { artifactId, artifactLabel, repositoryId, repositoryName } — any
// of them may be missing; scopes without a target are not offered.
export const WaiverDialog = ({ open, onClose, onCreated, vulnerabilityId, target = {}, defaultScope }) => {
  const { t } = useTranslation('security');
  const scopes = [
    target.artifactId && 'artifact',
    target.repositoryId && 'repository',
    'tenant',
  ].filter(Boolean);
  const initialScope = scopes.includes(defaultScope) ? defaultScope : scopes[0];

  const [scope, setScope] = useState(initialScope);
  const [days, setDays] = useState(90);
  const [reason, setReason] = useState('');
  const [justification, setJustification] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (open) {
      setScope(initialScope);
      setDays(90);
      setReason('');
      setJustification('');
      setError(null);
    }
    // Reset only when the dialog opens for a new finding.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, vulnerabilityId]);

  if (!open) return null;

  const reasonTooShort = reason.trim().length < MIN_REASON_LENGTH;

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (reasonTooShort || saving) return;
    setSaving(true);
    setError(null);
    try {
      const waiver = await findingsService.createWaiver({
        vulnerability_id: vulnerabilityId,
        scope,
        artifact_id: scope === 'artifact' ? target.artifactId : undefined,
        repository_id: scope === 'repository' ? target.repositoryId : undefined,
        reason: reason.trim(),
        expires_at: waiverExpiry(days),
        vex_justification: justification || undefined,
      });
      onCreated?.(waiver);
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  const scopeLabel = (value) => {
    if (value === 'artifact') return t('waivers.scope.artifact', { artifact: target.artifactLabel || '' });
    if (value === 'repository') return t('waivers.scope.repository', { repository: target.repositoryName || '' });
    return t('waivers.scope.tenant');
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" role="presentation">
      <form
        role="dialog"
        aria-modal="true"
        aria-labelledby="waiver-dialog-title"
        onSubmit={handleSubmit}
        className="w-full max-w-lg rounded-xl bg-white shadow-xl"
      >
        <div className="flex items-start justify-between border-b border-gray-200 p-5">
          <div className="flex items-start gap-3">
            <ShieldOff className="mt-0.5 h-5 w-5 text-amber-600" aria-hidden="true" />
            <div>
              <h2 id="waiver-dialog-title" className="text-lg font-semibold text-gray-900">
                {t('waivers.dialog.title', { id: vulnerabilityId })}
              </h2>
              <p className="mt-1 text-sm text-gray-600">{t('waivers.dialog.body')}</p>
            </div>
          </div>
          <button type="button" onClick={onClose} className="rounded p-1 text-gray-500 hover:bg-gray-100" aria-label={t('waivers.dialog.cancel')}>
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-5 p-5">
          <fieldset>
            <legend className="text-sm font-medium text-gray-900">{t('waivers.dialog.appliesTo')}</legend>
            <div className="mt-2 space-y-2">
              {scopes.map((value) => (
                <label key={value} className="flex items-center gap-2 text-sm text-gray-800">
                  <input
                    type="radio"
                    name="waiver-scope"
                    value={value}
                    checked={scope === value}
                    onChange={() => setScope(value)}
                  />
                  {scopeLabel(value)}
                </label>
              ))}
            </div>
          </fieldset>

          <div>
            <label htmlFor="waiver-duration" className="text-sm font-medium text-gray-900">{t('waivers.dialog.duration')}</label>
            <select
              id="waiver-duration"
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm"
            >
              {WAIVER_DURATIONS.map((value) => (
                <option key={value} value={value}>{t('waivers.dialog.days', { count: value })}</option>
              ))}
            </select>
            <p className="mt-1 text-xs text-gray-500">{t('waivers.dialog.durationHelp')}</p>
          </div>

          <div>
            <label htmlFor="waiver-vex" className="text-sm font-medium text-gray-900">{t('waivers.dialog.vex')}</label>
            <select
              id="waiver-vex"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm"
            >
              <option value="">{t('waivers.vex.affected')}</option>
              {VEX_JUSTIFICATIONS.map((value) => (
                <option key={value} value={value}>{t(`waivers.vex.${value}`)}</option>
              ))}
            </select>
            <p className="mt-1 text-xs text-gray-500">{t('waivers.dialog.vexHelp')}</p>
          </div>

          <div>
            <label htmlFor="waiver-reason" className="text-sm font-medium text-gray-900">{t('waivers.dialog.reason')}</label>
            <textarea
              id="waiver-reason"
              rows={4}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={t('waivers.dialog.reasonPlaceholder')}
              className="mt-1 block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm"
              maxLength={2000}
            />
            <p className="mt-1 text-xs text-gray-500">{t('waivers.dialog.reasonHelp', { count: MIN_REASON_LENGTH })}</p>
          </div>

          {error && (
            <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
              {t(waiverErrorKey(error))}
              {error.status === 400 && error.message ? ` ${error.message}` : ''}
            </p>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t border-gray-200 p-4">
          <button type="button" onClick={onClose} className="rounded-lg border border-gray-300 px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50">
            {t('waivers.dialog.cancel')}
          </button>
          <button
            type="submit"
            disabled={reasonTooShort || saving}
            className="rounded-lg bg-amber-600 px-4 py-2 text-sm font-medium text-white hover:bg-amber-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {saving ? t('waivers.dialog.saving') : t('waivers.dialog.submit')}
          </button>
        </div>
      </form>
    </div>
  );
};

export default WaiverDialog;
