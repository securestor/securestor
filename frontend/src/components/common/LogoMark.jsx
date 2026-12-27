import React from 'react';

/** The SecureStor mark. Decorative: put the product name beside it. Source: marketing/logo. */
const LogoMark = ({ className = 'w-8 h-8' }) => (
  <svg viewBox="0 0 100 100" className={className} aria-hidden="true">
    <path
      d="M42 12.6 73 30.5 42 48.4 11 30.5Z"
      fill="#2563eb"
      stroke="#2563eb"
      strokeWidth="4"
      strokeLinejoin="round"
    />
    <path
      d="M12 57.5 42 79.5 88 38.5"
      fill="none"
      stroke="#059669"
      strokeWidth="16"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export default LogoMark;
