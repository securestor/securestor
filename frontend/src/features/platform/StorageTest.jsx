import React from 'react';
import { CheckCircle2, MinusCircle, XCircle } from 'lucide-react';

const STEPS = { write: 'Write an object', read: 'Read it back', list: 'List it', delete: 'Delete it' };
// Only for storage zones
const STRICT = { large: 'Upload a large file in parts', range: 'Read a part of a file', pages: 'List many files' };

// TestResult shows the steps of a connection test.
export const TestResult = ({ result, strict = false }) => {
  const done = Object.fromEntries(result.steps.map((s) => [s.name, s]));
  return (
    <div role="status" className="space-y-3 text-sm">
      <p className={`font-medium ${result.ok ? 'text-green-700 dark:text-green-300' : 'text-red-700 dark:text-red-300'}`}>
        {result.ok ? 'The connection works.' : 'The connection does not work yet.'} <span className="break-all font-normal text-gray-500 dark:text-gray-400">{result.store}</span>
      </p>
      <ul className="space-y-2">
        {Object.entries(strict ? { ...STEPS, ...STRICT } : STEPS).map(([name, label]) => {
          const step = done[name];
          const Icon = !step ? MinusCircle : step.ok ? CheckCircle2 : XCircle;
          return (
            <li key={name} className="flex gap-2">
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${!step ? 'text-gray-400' : step.ok ? 'text-green-600' : 'text-red-600'}`} aria-hidden="true" />
              <div className="min-w-0 break-words text-gray-700 dark:text-gray-300">
                {label}: {!step ? 'not tried' : step.ok ? 'works' : 'failed'}
                {step?.message && <p className="text-gray-600 dark:text-gray-400">{step.message}{step.detail && ` (${step.detail})`}</p>}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
};
