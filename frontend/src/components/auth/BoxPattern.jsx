import React from 'react';

// Boxes arrive as bare outlines on the left and leave as the checked
// SecureStor mark on the right. Decorative.
const ROWS = 8;
const COLUMNS = 7;
const STEP_X = 142;
const STEP_Y = 123;
// Per row, the first column that is checked
const CHECKED_FROM = [4, 3, 4, 3, 5, 3, 4, 3];

const Outline = () => (
  <path
    d="M0-68 59-34V34L0 68-59 34V-34ZM-59-34 0 0 59-34M0 0V68"
    fill="none"
    stroke="#3e5a94"
    strokeWidth="2.5"
    strokeLinejoin="round"
  />
);

const Checked = () => (
  <g transform="translate(-68 -68) scale(1.36)" strokeLinecap="round" strokeLinejoin="round">
    <path d="M42 12.6 73 30.5 42 48.4 11 30.5Z" fill="#3b7df6" stroke="#3b7df6" strokeWidth="4" />
    <path d="M12 57.5 42 79.5 88 38.5" fill="none" stroke="#10b981" strokeWidth="16" />
  </g>
);

const cells = CHECKED_FROM.flatMap((from, row) =>
  Array.from({ length: COLUMNS }, (_, column) => ({
    key: `${row}-${column}`,
    x: column * STEP_X + (row % 2 ? STEP_X / 2 : 0),
    y: row * STEP_Y,
    checked: column >= from,
  })));

const BoxPattern = ({ className = '' }) => (
  <svg
    viewBox={`0 0 ${(COLUMNS - 0.5) * STEP_X} ${(ROWS - 1) * STEP_Y}`}
    preserveAspectRatio="xMidYMid slice"
    className={className}
    aria-hidden="true"
  >
    {cells.map(({ key, x, y, checked }) => (
      <g key={key} transform={`translate(${x} ${y})`}>{checked ? <Checked /> : <Outline />}</g>
    ))}
  </svg>
);

export default BoxPattern;
