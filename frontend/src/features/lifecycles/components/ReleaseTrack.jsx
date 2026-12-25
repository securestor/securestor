import React from 'react';
import { ArrowRight, Clock, FileCheck2, GitMerge, ShieldCheck, Users, Zap } from 'lucide-react';
import { ago, buildLabel, gateRules, waitingCount } from '../lifecyclesService';
import { AtRisk } from './ui';

// The release track: every stage is preceded by its gate, the checks a build
// must pass to enter it. Builds that wait for a gate are shown on the gate.

const RULE_ICONS = { after: GitMerge, require: FileCheck2, approval: Users, soak: Clock, auto: Zap };

function Gate({ stage, previousName, waiting, onOpen }) {
  const rules = gateRules(stage, previousName);
  return (
    <div className="relative flex w-44 shrink-0 flex-col items-center justify-center px-3 py-2">
      <span aria-hidden="true" className="absolute inset-x-0 top-1/2 h-px bg-gray-300 dark:bg-gray-600" />
      <ArrowRight aria-hidden="true" className="absolute right-0 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-300 dark:text-gray-600" />
      <div aria-label={`Gate to ${stage.name}`} role="group"
        className="relative z-10 w-full rounded-lg border border-gray-200 bg-white px-2.5 py-2 text-xs shadow-sm dark:border-gray-600 dark:bg-gray-800">
        <div className="mb-1 flex items-center gap-1 font-semibold text-gray-700 dark:text-gray-200">
          <ShieldCheck className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" aria-hidden="true" /> Gate
        </div>
        {rules.length === 0 ? (
          <p className="text-gray-500 dark:text-gray-400">Open: no checks</p>
        ) : (
          <ul className="space-y-0.5">
            {rules.map((r) => {
              const Icon = RULE_ICONS[r.kind];
              return (
                <li key={r.kind} className="flex items-start gap-1 text-gray-600 dark:text-gray-300">
                  <Icon className="mt-0.5 h-3 w-3 shrink-0 text-gray-400" aria-hidden="true" />
                  <span>{r.label}</span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      {waiting > 0 && (
        <button type="button" onClick={onOpen}
          className="relative z-10 mt-2 rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-amber-300 hover:bg-amber-200 dark:bg-amber-900/40 dark:text-amber-100 dark:ring-amber-700">
          {waiting} waiting
        </button>
      )}
    </div>
  );
}

function stripe(column) {
  if (column.at_risk > 0) return 'border-t-red-500';
  if (waitingCount(column)) return 'border-t-amber-400';
  if (column.current?.kind === 'rollback') return 'border-t-purple-500';
  if (column.current) return 'border-t-emerald-500';
  return 'border-t-gray-300 dark:border-t-gray-600';
}

// SharedStage: several projects have a build in the stage; the latest ones.
const LATEST = 3;
function SharedStage({ column }) {
  return (
    <>
      <p className="text-lg font-semibold text-gray-900 dark:text-white">{column.project_count} projects</p>
      <ul aria-label={`Latest in ${column.stage.name}`} className="mt-1 space-y-0.5 text-xs">
        {column.projects.slice(0, LATEST).map(({ name, current }) => (
          <li key={name} className="flex justify-between gap-2">
            <span className="truncate text-gray-700 dark:text-gray-200" title={buildLabel(current.build)}>{buildLabel(current.build)}</span>
            <span className="shrink-0 text-gray-500 dark:text-gray-400" title={new Date(current.since).toLocaleString()}>{ago(current.since)}</span>
          </li>
        ))}
      </ul>
    </>
  );
}

function StageCard({ column, onOpen }) {
  const { stage, current } = column;
  return (
    <section aria-label={`Stage ${stage.name}`}
      className={`flex w-60 shrink-0 flex-col rounded-xl border border-t-4 border-gray-200 bg-white p-4 shadow-sm dark:border-gray-700 dark:bg-gray-800 ${stripe(column)}`}>
      <div className="flex items-center justify-between gap-2">
        <h3 className="truncate font-semibold text-gray-900 dark:text-white">{stage.name}</h3>
        {column.at_risk > 0 && <span className="ml-auto"><AtRisk label={column.project_count > 1 ? `${column.at_risk} at risk` : 'at risk'} /></span>}
        {stage.auto_promote && (
          <span className="inline-flex items-center gap-0.5 rounded bg-blue-50 px-1.5 py-0.5 text-[11px] font-medium text-blue-700 dark:bg-blue-900/40 dark:text-blue-200">
            <Zap className="h-3 w-3" aria-hidden="true" /> auto
          </span>
        )}
      </div>
      <div className="mt-3 flex-1">
        {column.project_count > 1 && <SharedStage column={column} />}
        {column.project_count <= 1 && (current ? (
          <>
            <p className="text-lg font-semibold text-gray-900 dark:text-white">{buildLabel(current.build)}</p>
            <p className="text-xs text-gray-500 dark:text-gray-400">
              {current.build.version && <span>{current.build.version} · </span>}
              <span title={new Date(current.since).toLocaleString()}>{ago(current.since)}</span>
            </p>
            {current.kind === 'rollback' && (
              <span className="mt-1 inline-flex rounded bg-purple-50 px-1.5 py-0.5 text-[11px] font-medium text-purple-700 dark:bg-purple-900/40 dark:text-purple-200">rolled back</span>
            )}
          </>
        ) : (
          <p className="text-sm text-gray-400 dark:text-gray-500">No build yet</p>
        ))}
      </div>
      <div className="mt-3 flex items-end justify-between gap-2 text-xs text-gray-500 dark:text-gray-400">
        <span className="truncate">{stage.views?.length ? `Served by ${stage.views.map((v) => v.name).join(', ')}` : ''}</span>
        <button type="button" onClick={onOpen} aria-label={`Open stage ${stage.name}`}
          className="shrink-0 font-medium text-blue-600 hover:underline dark:text-blue-400">
          {column.project_count > 1 ? 'All projects' : 'Details'}
        </button>
      </div>
    </section>
  );
}

export default function ReleaseTrack({ board, onOpenStage }) {
  return (
    <ol aria-label="Release track" className="flex items-stretch overflow-x-auto pb-3">
      {board.stages.map((col, i) => (
        <li key={col.stage.id} className="flex items-stretch">
          <Gate stage={col.stage} previousName={board.stages[i - 1]?.stage.name}
            waiting={waitingCount(col)} onOpen={() => onOpenStage(col.stage.name)} />
          <StageCard column={col} onOpen={() => onOpenStage(col.stage.name)} />
        </li>
      ))}
    </ol>
  );
}
