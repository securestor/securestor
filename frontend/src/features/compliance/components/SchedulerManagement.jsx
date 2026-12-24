import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Bell, CheckCircle, Clock, Play, RefreshCw, Trash2 } from 'lucide-react';
import complianceAPI from '../../../services/api/complianceAPI';

// The jobs the server runs (internal/scheduler/compliance_scheduler.go).
const JOBS = {
  retention: {
    name: 'Data retention', icon: Clock, tone: 'text-blue-600',
    description: 'Runs every enabled retention rule that has not run in the last day. Artifacts under legal hold are kept.',
  },
  erasure: {
    name: 'Data erasure', icon: Trash2, tone: 'text-red-600',
    description: 'Runs approved erasure requests whose scheduled time has come.',
  },
  notifications: {
    name: 'Retention notifications', icon: Bell, tone: 'text-purple-600',
    description: 'Sends the retention notifications that are waiting, including those that failed before.',
  },
};

const nameOf = (job) => JOBS[job]?.name || job;

// every turns 3600 into "Every hour".
export const every = (seconds) => {
  const units = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
  const [size, unit] = units.find(([n]) => seconds >= n && seconds % n === 0) || units[3];
  const n = seconds / size;
  return n === 1 ? `Every ${unit}` : `Every ${n} ${unit}s`;
};

const when = (at) => new Date(at).toLocaleString();

const lastRun = (job) => {
  if (job.active) return 'Running now';
  if (!job.last_run) return 'Not since this server started';
  return `${when(job.last_run)}: ${job.last_failed ? 'failed, see the server log' : 'succeeded'}`;
};

const SchedulerManagement = () => {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setStatus(await complianceAPI.getSchedulerStatus());
      setError('');
    } catch (err) {
      setError(err.message || 'The scheduler status could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = setInterval(load, 30000);
    return () => clearInterval(timer);
  }, [load]);

  const start = async (job) => {
    setStarting(job);
    setNotice('');
    setError('');
    try {
      await complianceAPI.triggerSchedulerJob(job);
      await load();
      setNotice(`${nameOf(job)} started. Refresh to see the result.`);
    } catch (err) {
      setError(`${nameOf(job)} was not started: ${err.message}`);
    } finally {
      setStarting('');
    }
  };

  return (
    <div className="space-y-6 p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Automation Scheduler</h1>
          <p className="text-sm text-gray-600 dark:text-gray-400">Compliance jobs that run by themselves.</p>
        </div>
        <button type="button" onClick={load} disabled={loading}
          className="inline-flex items-center gap-2 rounded-md border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-200">
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" /> Refresh
        </button>
      </div>

      {error && (
        <p role="alert" className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-900/30 dark:text-red-200">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" /> {error}
        </p>
      )}
      {notice && (
        <p role="status" className="flex items-center gap-2 rounded-md border border-green-200 bg-green-50 px-3 py-2 text-sm text-green-800 dark:border-green-800 dark:bg-green-900/30 dark:text-green-200">
          <CheckCircle className="h-4 w-4 shrink-0" aria-hidden="true" /> {notice}
        </p>
      )}
      {!status && loading && <p className="text-sm text-gray-600 dark:text-gray-400" aria-busy="true">Loading…</p>}

      {status && (
        <>
          <p className="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <span className={`h-2 w-2 rounded-full ${status.running ? 'bg-green-500' : 'bg-gray-400'}`} aria-hidden="true" />
            {status.running
              ? 'The scheduler is running on this server.'
              : 'The scheduler is not running on this server. With several servers, only one of them runs the jobs.'}
          </p>
          <ul className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {status.jobs.map((job) => {
              const { icon: Icon = Clock, tone = 'text-gray-500', description = '' } = JOBS[job.job] || {};
              return (
                <li key={job.job} className="flex flex-col rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-700 dark:bg-gray-800">
                  <h2 className="flex items-center gap-2 font-medium text-gray-900 dark:text-white">
                    <Icon className={`h-5 w-5 ${tone}`} aria-hidden="true" /> {nameOf(job.job)}
                  </h2>
                  <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">{description}</p>
                  <dl className="my-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm text-gray-900 dark:text-gray-200">
                    <dt className="text-gray-500 dark:text-gray-400">Checks</dt><dd>{every(job.interval_seconds)}</dd>
                    <dt className="text-gray-500 dark:text-gray-400">Last run</dt>
                    <dd className={job.last_failed && !job.active ? 'text-red-700 dark:text-red-300' : ''}>{lastRun(job)}</dd>
                    <dt className="text-gray-500 dark:text-gray-400">Next run</dt><dd>{job.next_run ? when(job.next_run) : 'Not planned here'}</dd>
                  </dl>
                  <button type="button" onClick={() => start(job.job)} disabled={!status.running || job.active || Boolean(starting)}
                    aria-label={`Run ${nameOf(job.job)} now`}
                    className="mt-auto inline-flex items-center justify-center gap-2 rounded-md border border-gray-300 px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-700">
                    <Play className="h-4 w-4" aria-hidden="true" /> {starting === job.job ? 'Starting…' : 'Run now'}
                  </button>
                </li>
              );
            })}
          </ul>
          <p className="text-sm text-gray-600 dark:text-gray-400">Running a job by hand does only what is due and does not change its schedule.</p>
        </>
      )}
    </div>
  );
};

export default SchedulerManagement;
