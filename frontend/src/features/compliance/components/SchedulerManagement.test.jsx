import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';

import SchedulerManagement, { every } from './SchedulerManagement';
import complianceAPI from '../../../services/api/complianceAPI';

jest.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: { getSchedulerStatus: jest.fn(), triggerSchedulerJob: jest.fn() },
}));

const status = {
  running: true,
  jobs: [
    { job: 'retention', interval_seconds: 3600, active: false, last_run: '2026-12-23T08:00:00Z', next_run: '2026-12-23T09:00:00Z' },
    { job: 'erasure', interval_seconds: 300, active: false, last_run: '2026-12-23T08:55:00Z', last_failed: true, next_run: '2026-12-23T09:00:00Z' },
    { job: 'notifications', interval_seconds: 14400, active: false },
  ],
};

beforeEach(() => {
  jest.clearAllMocks();
  complianceAPI.getSchedulerStatus.mockResolvedValue(status);
});

test('intervals read as words', () => {
  expect([300, 3600, 14400, 86400, 90].map(every)).toEqual(['Every 5 minutes', 'Every hour', 'Every 4 hours', 'Every day', 'Every 90 seconds']);
});

test('shows what the server reports, failures included', async () => {
  render(<SchedulerManagement />);
  expect(await screen.findByText('Every hour')).toBeInTheDocument();
  expect(screen.getByText('The scheduler is running on this server.')).toBeInTheDocument();
  expect(screen.getByText(/succeeded/)).toBeInTheDocument();
  expect(screen.getByText(/failed, see the server log/)).toBeInTheDocument();
  expect(screen.getByText('Not since this server started')).toBeInTheDocument();
  expect(screen.queryByText(/integrity/i)).not.toBeInTheDocument();
});

test('runs a job and says so; a refusal is shown', async () => {
  render(<SchedulerManagement />);
  complianceAPI.triggerSchedulerJob.mockResolvedValueOnce({ status: 'started' });
  fireEvent.click(await screen.findByRole('button', { name: 'Run Data erasure now' }));
  expect(await screen.findByRole('status')).toHaveTextContent('Data erasure started');
  expect(complianceAPI.triggerSchedulerJob).toHaveBeenCalledWith('erasure');

  complianceAPI.triggerSchedulerJob.mockRejectedValueOnce(new Error('This job is already running'));
  fireEvent.click(screen.getByRole('button', { name: 'Run Data retention now' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Data retention was not started: This job is already running');
});

test('jobs cannot be started where the scheduler does not run', async () => {
  complianceAPI.getSchedulerStatus.mockResolvedValue({ ...status, running: false });
  render(<SchedulerManagement />);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Run Data retention now' })).toBeDisabled());
  expect(screen.getByText(/not running on this server/)).toBeInTheDocument();
});
