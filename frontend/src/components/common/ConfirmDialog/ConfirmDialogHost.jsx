import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, HelpCircle } from 'lucide-react';
import { useTranslation } from '../../../hooks/useTranslation';
import { setConfirmHost } from './confirmAction';

// Actions that take nothing away; all others get a red button.
const HARMLESS = new Set(['restore', 'freeze', 'publish', 'checkFiles']);

// ConfirmDialogHost shows the questions of confirmAction, one at a time.
export const ConfirmDialogHost = () => {
  const { t } = useTranslation('common');
  const [question, setQuestion] = useState(null);
  const answer = useRef(null);
  const box = useRef(null);
  const cancel = useRef(null);

  const close = useCallback((agreed) => {
    const resolve = answer.current;
    answer.current = null;
    setQuestion(null);
    resolve?.(agreed);
  }, []);

  useEffect(() => {
    const remove = setConfirmHost((next) => new Promise((resolve) => {
      answer.current?.(false); // a new question replaces an open one
      answer.current = resolve;
      setQuestion(next);
    }));
    return () => {
      remove();
      answer.current?.(false);
      answer.current = null;
    };
  }, []);

  useEffect(() => {
    if (!question) return undefined;
    const opener = document.activeElement;
    cancel.current?.focus(); // so that Enter does not delete by accident
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation(); // the window below stays open
        close(false);
      } else if (e.key === 'Tab') {
        const buttons = [...box.current.querySelectorAll('button')];
        const at = buttons.indexOf(document.activeElement);
        e.preventDefault();
        buttons[(at + (e.shiftKey ? -1 : 1) + buttons.length) % buttons.length].focus();
      }
    };
    const leave = () => close(false);
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('popstate', leave);
    return () => {
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('popstate', leave);
      if (opener?.isConnected) opener.focus?.();
    };
  }, [question, close]);

  if (!question) return null;
  const danger = !HARMLESS.has(question.action);
  const Icon = danger ? AlertTriangle : HelpCircle;
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4">
      <div role="presentation" className="absolute inset-0 bg-gray-900/50" onClick={() => close(false)} />
      <div
        ref={box} role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby={question.message ? 'confirm-message' : undefined}
        className="relative max-h-[90vh] w-full max-w-md overflow-y-auto rounded-xl bg-white p-6 shadow-2xl dark:bg-gray-800"
      >
        <div className="flex items-start gap-4">
          <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full ${danger ? 'bg-red-100 text-red-700' : 'bg-blue-100 text-blue-700'}`}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <h2 id="confirm-title" className="break-words text-base font-semibold text-gray-900 dark:text-white">{question.title}</h2>
            {question.message && <p id="confirm-message" className="mt-2 break-words text-sm text-gray-600 dark:text-gray-300">{question.message}</p>}
          </div>
        </div>
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <button
            ref={cancel} type="button" onClick={() => close(false)}
            className="rounded-lg border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2"
          >
            {t('confirm.cancel')}
          </button>
          <button
            type="button" onClick={() => close(true)}
            className={`rounded-lg px-4 py-2 text-sm font-medium text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 ${danger ? 'bg-red-600 hover:bg-red-700 focus-visible:ring-red-500' : 'bg-blue-600 hover:bg-blue-700 focus-visible:ring-blue-500'}`}
          >
            {t(`confirm.${question.action}`)}
          </button>
        </div>
      </div>
    </div>
  );
};
