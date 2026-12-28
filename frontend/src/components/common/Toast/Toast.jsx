import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle, Info, Trash2, X, XCircle } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';

// The colour says how it went, not what was done: red is only for failures.
// Something deleted on request went well, but is gone, so it is neutral.
const STYLES = {
  success: { Icon: CheckCircle, icon: 'text-green-700', box: 'border-green-300 bg-green-50 text-green-900' },
  deleted: { Icon: Trash2, icon: 'text-gray-600', box: 'border-gray-300 bg-white text-gray-900' },
  error: { Icon: XCircle, icon: 'text-red-700', box: 'border-red-300 bg-red-50 text-red-900' },
  warning: { Icon: AlertTriangle, icon: 'text-amber-700', box: 'border-amber-300 bg-amber-50 text-amber-900' },
  info: { Icon: Info, icon: 'text-blue-700', box: 'border-blue-300 bg-blue-50 text-blue-900' },
};

export const Toast = ({ message, type = 'info', onClose, duration = 5000 }) => {
  const { t } = useTranslation('common');
  const [held, setHeld] = useState(false); // being read: under the mouse or focused
  const close = useRef(onClose);
  close.current = onClose; // a new function must not start the time again

  useEffect(() => {
    if (held || !(duration > 0)) return undefined;
    const timer = setTimeout(() => close.current(), duration);
    return () => clearTimeout(timer);
  }, [duration, held]);

  const { Icon, icon, box } = STYLES[type] || STYLES.info;
  return (
    <div
      role={type === 'error' ? 'alert' : undefined}
      onMouseEnter={() => setHeld(true)} onMouseLeave={() => setHeld(false)}
      onFocus={() => setHeld(true)} onBlur={() => setHeld(false)}
      className={`pointer-events-auto flex items-start gap-3 rounded-lg border p-4 shadow-lg ${box}`}
    >
      <Icon className={`h-5 w-5 shrink-0 ${icon}`} aria-hidden="true" />
      <p className="min-w-0 flex-1 break-words text-sm font-medium">{message}</p>
      <button type="button" onClick={onClose} aria-label={t('buttons.close')} className="shrink-0 rounded-full p-1 transition hover:bg-black/5">
        <X className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
};
