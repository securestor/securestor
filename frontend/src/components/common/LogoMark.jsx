import React from 'react';

/** The SecureStor mark. Decorative: put the product name beside it. `onDark` is for dark backgrounds. */
const LogoMark = ({ className = 'w-8 h-8', onDark = false }) => {
  const lid = onDark ? '#ffffff' : '#2563eb';
  return (
    <svg viewBox="0 0 100 100" className={className} aria-hidden="true">
      <path
        d="M42 12.6 73 30.5 42 48.4 11 30.5Z"
        fill={lid}
        stroke={lid}
        strokeWidth="4"
        strokeLinejoin="round"
      />
      <path
        d="M12 57.5 42 79.5 88 38.5"
        fill="none"
        stroke={onDark ? '#34d399' : '#059669'}
        strokeWidth="16"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};

export default LogoMark;
