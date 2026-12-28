import React, { createContext, useContext, useMemo, useRef, useState, useCallback } from 'react';
import { Toast } from '../components/common/Toast/Toast';

const ToastContext = createContext();

export const useToast = () => {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return context;
};

export const ToastProvider = ({ children }) => {
  const [toasts, setToasts] = useState([]);
  const lastId = useRef(0);

  const addToast = useCallback((message, type = 'info', duration = 5000) => {
    lastId.current += 1; // two in the same moment need different ids
    const id = lastId.current;
    setToasts((prev) => [...prev, { id, message, type, duration }]);
  }, []);

  const removeToast = useCallback((id) => {
    setToasts((prev) => prev.filter((toast) => toast.id !== id));
  }, []);

  const showSuccess = useCallback((message) => addToast(message, 'success'), [addToast]);
  // Something was deleted, revoked or removed as asked. Name it in the message.
  const showDeleted = useCallback((message) => addToast(message, 'deleted'), [addToast]);
  const showError = useCallback((message) => addToast(message, 'error', 10000), [addToast]);
  const showWarning = useCallback((message) => addToast(message, 'warning'), [addToast]);
  const showInfo = useCallback((message) => addToast(message, 'info'), [addToast]);

  const value = useMemo(
    () => ({ addToast, showSuccess, showDeleted, showError, showWarning, showInfo }),
    [addToast, showSuccess, showDeleted, showError, showWarning, showInfo],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div aria-live="polite" className="pointer-events-none fixed right-4 top-4 z-[80] w-[calc(100vw-2rem)] max-w-sm space-y-2">
        {toasts.map((toast) => (
          <Toast
            key={toast.id}
            message={toast.message}
            type={toast.type}
            duration={toast.duration}
            onClose={() => removeToast(toast.id)}
          />
        ))}
      </div>
    </ToastContext.Provider>
  );
};
