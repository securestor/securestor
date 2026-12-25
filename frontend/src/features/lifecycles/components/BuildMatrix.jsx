import React from 'react';
import { Check, CircleDot, Clock, Rocket, ShieldCheck } from 'lucide-react';
import { buildLabel, nextStageFor } from '../lifecyclesService';
import { button } from './ui';

// Builds against stages: where each recent build is, has been, or waits.

function cellState(column, build) {
  if (column.projects.some((p) => p.current.build.id === build.id)) return 'current';
  if (column.pending.some((p) => p.build.id === build.id)) return 'waiting';
  if (build.stages.includes(column.stage.name)) return 'reached';
  return 'none';
}

const CELLS = {
  current: { Icon: CircleDot, cls: 'bg-emerald-600 text-white', text: 'current' },
  reached: { Icon: Check, cls: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-900/30 dark:text-emerald-300 dark:ring-emerald-800', text: 'reached' },
  waiting: { Icon: Clock, cls: 'bg-amber-50 text-amber-700 ring-1 ring-amber-300 dark:bg-amber-900/30 dark:text-amber-200 dark:ring-amber-700', text: 'waiting at the gate' },
};

function Cell({ state, stage, build }) {
  const c = CELLS[state];
  const label = `${buildLabel(build)} in ${stage}: ${c ? c.text : 'not reached'}`;
  if (!c) return <span className="mx-auto block h-1.5 w-1.5 rounded-full bg-gray-300 dark:bg-gray-600" title={label} aria-label={label} role="img" />;
  const { Icon } = c;
  return (
    <span className={`mx-auto flex h-6 w-6 items-center justify-center rounded-full ${c.cls}`} title={label} aria-label={label} role="img">
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
    </span>
  );
}

export default function BuildMatrix({ board, onPromote }) {
  const { lifecycle } = board;
  if (board.builds.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-gray-300 p-6 text-sm text-gray-600 dark:border-gray-600 dark:text-gray-300">
        <p className="font-medium text-gray-900 dark:text-white">No builds yet</p>
        <p className="mt-1">Report a build from your pipeline, then upload its files to it:</p>
        <pre className="mt-2 overflow-x-auto rounded-md bg-gray-900 p-3 text-xs text-gray-100">
{`securestor-cli build start NAME --lifecycle ${lifecycle.name}
securestor-cli upload FILE --repository REPO --build current
securestor-cli build finish passed`}
        </pre>
      </div>
    );
  }
  return (
    <div className="overflow-x-auto rounded-xl border border-gray-200 bg-white dark:border-gray-700 dark:bg-gray-800">
      <table className="w-full text-sm" aria-label="Builds">
        <thead className="bg-gray-50 text-xs text-gray-500 dark:bg-gray-900/40 dark:text-gray-400">
          <tr>
            <th scope="col" className="px-4 py-2 text-left font-medium">Build</th>
            {board.stages.map((col) => <th key={col.stage.id} scope="col" className="px-2 py-2 text-center font-medium">{col.stage.name}</th>)}
            <th scope="col" className="px-4 py-2"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
          {board.builds.map((b) => {
            const next = nextStageFor(lifecycle, b);
            return (
              <tr key={b.id} className="hover:bg-gray-50/60 dark:hover:bg-gray-700/30">
                <th scope="row" className="px-4 py-2 text-left font-normal">
                  <div className="flex items-center gap-1.5">
                    <span className="font-medium text-gray-900 dark:text-white">{buildLabel(b)}</span>
                    {b.ci_verified && <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" aria-label="CI verified" role="img" />}
                    {b.status !== 'passed' && (
                      <span className="rounded bg-gray-100 px-1.5 text-[11px] text-gray-600 dark:bg-gray-700 dark:text-gray-300">{b.status}</span>
                    )}
                  </div>
                  {b.version && <div className="text-xs text-gray-500 dark:text-gray-400">{b.version}</div>}
                </th>
                {board.stages.map((col) => (
                  <td key={col.stage.id} className="px-2 py-2 text-center">
                    <Cell state={cellState(col, b)} stage={col.stage.name} build={b} />
                  </td>
                ))}
                <td className="px-4 py-2 text-right">
                  {!next && <span className="text-xs text-gray-500 dark:text-gray-400">In every stage</span>}
                  {next && onPromote && (
                    <button type="button" className={button} onClick={() => onPromote(b)} aria-label={`Promote ${buildLabel(b)}`}>
                      <Rocket className="h-3.5 w-3.5" aria-hidden="true" />
                      To {next.name}
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
