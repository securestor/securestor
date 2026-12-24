import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { accessService } from '../accessService';
import { userLabel } from '../accessModel';

// UserPicker searches active users as you type and reports the one chosen.
// exclude hides users already chosen.
const UserPicker = ({ onPick, exclude = [], label = 'Add a person', id = 'user-picker' }) => {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  const [open, setOpen] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!open) return undefined;
    let cancelled = false;
    const timer = setTimeout(() => {
      accessService
        .searchUsers(query)
        .then((users) => {
          if (!cancelled) {
            setResults(users);
            setFailed(false);
          }
        })
        .catch(() => !cancelled && setFailed(true));
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query, open]);

  const shown = results.filter((u) => !exclude.includes(u.id));

  return (
    <div className="relative">
      <label htmlFor={id} className="block text-sm font-medium text-gray-700 dark:text-gray-300">
        {label}
      </label>
      <div className="relative mt-1">
        <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400" aria-hidden="true" />
        <input
          id={id}
          type="search"
          value={query}
          placeholder="Search by name or email"
          onFocus={() => setOpen(true)}
          onBlur={() => setTimeout(() => setOpen(false), 150)}
          onChange={(e) => setQuery(e.target.value)}
          className="w-full rounded-lg border border-gray-300 py-2 pl-9 pr-3 text-sm focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 dark:border-gray-600 dark:bg-gray-700 dark:text-white"
          autoComplete="off"
        />
      </div>
      {open && (
        <ul role="listbox" aria-label="Matching users"
          className="absolute z-20 mt-1 max-h-60 w-full overflow-y-auto rounded-lg border border-gray-200 bg-white shadow-lg dark:border-gray-600 dark:bg-gray-800">
          {failed && <li className="px-3 py-2 text-sm text-red-700">Could not search users.</li>}
          {!failed && shown.length === 0 && <li className="px-3 py-2 text-sm text-gray-500">No matching users.</li>}
          {shown.map((u) => (
            <li key={u.id} role="option" aria-selected="false">
              <button
                type="button"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  onPick(u);
                  setQuery('');
                }}
                className="block w-full px-3 py-2 text-left text-sm hover:bg-blue-50 dark:hover:bg-gray-700"
              >
                {userLabel(u)}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default UserPicker;
