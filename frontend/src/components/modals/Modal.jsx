import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import { useTranslation } from '../../hooks/useTranslation';

const SIZES = { sm: 'max-w-md', md: 'max-w-2xl', lg: 'max-w-4xl', xl: 'max-w-6xl' };
const FIELDS = 'input:not([type="hidden"]), select, textarea';
const FOCUSABLE = `a[href], button, ${FIELDS}, [tabindex]:not([tabindex="-1"])`;

// The buttons of a window's footer
export const modalButton = 'rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50';
export const modalButtonDark = `${modalButton} dark:border-gray-600 dark:bg-gray-700 dark:text-gray-300 dark:hover:bg-gray-600`; // in a dark window
export const modalPrimary = 'inline-flex items-center rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50';

const usable = (root, selector) => [...(root?.querySelectorAll(selector) || [])]
  .filter((el) => !el.disabled && !el.closest('.hidden'));

const open = []; // the windows on screen; keys go to the last one

/**
 * Modal is the app's window. It keeps the focus inside, closes on Escape and
 * gives the focus back.
 *
 * footer: the buttons, always visible below the content.
 * keepOpen: a click beside the window does not close it. For forms, where that would lose what was typed.
 * busy: it cannot be closed, because something is being saved.
 * dark: its content has colours for the dark theme.
 */
export const Modal = ({ isOpen = true, onClose, title, subtitle, children, footer, size = 'md', keepOpen = false, busy = false, dark = false }) => {
  const { t } = useTranslation('common');
  const titleId = useId();
  const panel = useRef(null);
  const content = useRef(null);
  const close = useRef(null);
  const opener = useRef(null); // noted before a field with autoFocus takes the focus
  if (!isOpen) opener.current = null;
  else if (!opener.current) opener.current = document.activeElement;
  close.current = () => { if (!busy) onClose(); };

  useEffect(() => {
    if (!isOpen) return undefined;
    const from = opener.current;
    const self = {};
    open.push(self);
    if (!panel.current.contains(document.activeElement)) (usable(content.current, FIELDS)[0] || panel.current).focus();

    const onKey = (e) => {
      if (open[open.length - 1] !== self || e.defaultPrevented) return;
      const above = document.activeElement?.closest('[role="dialog"], [role="alertdialog"]');
      if (above && !panel.current.contains(above)) return; // another kind of window lies on top
      if (e.key === 'Escape') {
        close.current();
      } else if (e.key === 'Tab') {
        const all = usable(panel.current, FOCUSABLE);
        if (!all.length) all.push(panel.current); // while busy
        const last = all[all.length - 1];
        const at = document.activeElement;
        const outside = !panel.current.contains(at) || at === panel.current;
        if (e.shiftKey ? outside || at === all[0] : at === last || !panel.current.contains(at)) {
          e.preventDefault();
          (e.shiftKey ? last : all[0]).focus();
        }
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      open.splice(open.indexOf(self), 1);
      if (from?.isConnected) from.focus?.();
    };
  }, [isOpen]);

  if (!isOpen) return null;
  const line = dark ? 'border-gray-200 dark:border-gray-700' : 'border-gray-200';
  return (
    <div className="fixed inset-0 z-50 !mt-0 overflow-y-auto">
      <div className="flex min-h-screen items-center justify-center p-4">
        <div role="presentation" className="fixed inset-0 bg-gray-500 bg-opacity-75" onClick={keepOpen ? undefined : () => close.current()} />
        <div
          ref={panel} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId}
          className={`relative flex max-h-[90vh] w-full flex-col rounded-lg bg-white shadow-xl outline-none ${dark ? 'dark:bg-gray-800' : ''} ${SIZES[size]}`}
        >
          <div className={`flex shrink-0 items-start justify-between gap-4 border-b px-6 py-4 ${line}`}>
            <div className="min-w-0">
              <h3 id={titleId} className={`break-words text-lg font-semibold text-gray-900 ${dark ? 'dark:text-white' : ''}`}>{title}</h3>
              {subtitle && <p className={`mt-1 break-words text-sm text-gray-600 ${dark ? 'dark:text-gray-300' : ''}`}>{subtitle}</p>}
            </div>
            <button
              type="button" onClick={() => close.current()} disabled={busy} aria-label={t('buttons.close')}
              className={`shrink-0 rounded-lg p-1 text-gray-500 transition hover:bg-gray-100 disabled:opacity-50 ${dark ? 'dark:hover:bg-gray-700' : ''}`}
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
          <div ref={content} className="flex-1 overflow-y-auto px-6 py-4">{children}</div>
          {footer && <div className={`flex shrink-0 flex-wrap items-center justify-end gap-3 border-t px-6 py-4 ${line}`}>{footer}</div>}
        </div>
      </div>
    </div>
  );
};
