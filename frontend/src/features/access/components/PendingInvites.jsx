import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Mail, RefreshCw, XCircle } from 'lucide-react';
import { accessService } from '../accessService';
import { canResend, inviteState } from '../accessModel';

const TONES = {
  green: 'bg-green-100 text-green-800',
  blue: 'bg-blue-100 text-blue-800',
  yellow: 'bg-yellow-100 text-yellow-800',
  red: 'bg-red-100 text-red-800',
  gray: 'bg-gray-100 text-gray-700',
};

const fmt = (iso) => (iso ? new Date(iso).toLocaleString() : '—');

// PendingInvites lists invitations with their email delivery state, so an
// administrator sees an invitation whose email did not go out and can resend
// it once email works. refreshKey reloads the list (e.g. after inviting).
const PendingInvites = ({ refreshKey = 0, onMessage }) => {
  const [invites, setInvites] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);

  const load = useCallback(() => {
    accessService
      .invites()
      .then((list) => {
        setInvites(list);
        setError(null);
      })
      .catch((err) => setError(err.message || 'Could not load invitations'));
  }, []);

  useEffect(load, [load, refreshKey]);

  const act = async (inv, action) => {
    setBusy(inv.id);
    try {
      if (action === 'resend') {
        await accessService.resendInvite(inv.id);
        onMessage?.({ type: 'success', text: `Invitation emailed again to ${inv.email}. The earlier link no longer works.` });
      } else {
        await accessService.cancelInvite(inv.id);
        onMessage?.({ type: 'success', text: `Invitation for ${inv.email} cancelled.` });
      }
    } catch (err) {
      onMessage?.({ type: 'error', text: err.message || 'The request failed' });
    } finally {
      setBusy(null);
      load();
    }
  };

  if (error) {
    return <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">{error}</p>;
  }
  if (!invites) return <p className="p-4 text-sm text-gray-500">Loading invitations…</p>;

  const failed = invites.filter((i) => i.email_status === 'failed' && canResend(i)).length;

  return (
    <div className="space-y-3">
      {failed > 0 && (
        <div role="alert" className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
          <AlertTriangle className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
          <p>
            {failed === 1 ? '1 invitation was' : `${failed} invitations were`} saved but not emailed. Check the
            email settings, then resend.
          </p>
        </div>
      )}
      {invites.length === 0 ? (
        <p className="rounded-lg border border-dashed border-gray-300 p-6 text-center text-sm text-gray-500">
          No open invitations.
        </p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-gray-200 dark:border-gray-700">
          <table className="min-w-full text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-600 dark:bg-gray-700 dark:text-gray-300">
              <tr>
                <th className="px-4 py-2">Email</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Last email attempt</th>
                <th className="px-4 py-2">Expires</th>
                <th className="px-4 py-2"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
              {invites.map((inv) => {
                const st = inviteState(inv);
                return (
                  <tr key={inv.id}>
                    <td className="px-4 py-2">
                      <div className="font-medium text-gray-900 dark:text-white">{inv.email}</div>
                      {inv.email_status === 'failed' && inv.email_error_message && (
                        <div className="mt-0.5 text-xs text-red-700">{inv.email_error_message}</div>
                      )}
                    </td>
                    <td className="px-4 py-2">
                      <span className={`rounded px-2 py-0.5 text-xs font-medium ${TONES[st.tone]}`}>{st.label}</span>
                    </td>
                    <td className="px-4 py-2 text-gray-600 dark:text-gray-300">{fmt(inv.last_email_attempt_at || inv.email_sent_at)}</td>
                    <td className="px-4 py-2 text-gray-600 dark:text-gray-300">{fmt(inv.expires_at)}</td>
                    <td className="px-4 py-2 text-right whitespace-nowrap">
                      {canResend(inv) && (
                        <>
                          <button type="button" disabled={busy === inv.id} onClick={() => act(inv, 'resend')}
                            className="inline-flex items-center gap-1 rounded px-2 py-1 text-blue-700 hover:bg-blue-50 disabled:opacity-50"
                            aria-label={`Resend invitation to ${inv.email}`}>
                            {busy === inv.id ? <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Mail className="h-4 w-4" aria-hidden="true" />}
                            Resend
                          </button>
                          <button type="button" disabled={busy === inv.id} onClick={() => act(inv, 'cancel')}
                            className="ml-1 inline-flex items-center gap-1 rounded px-2 py-1 text-red-700 hover:bg-red-50 disabled:opacity-50"
                            aria-label={`Cancel invitation for ${inv.email}`}>
                            <XCircle className="h-4 w-4" aria-hidden="true" />
                            Cancel
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default PendingInvites;
