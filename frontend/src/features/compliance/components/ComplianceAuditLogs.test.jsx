import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import ComplianceAuditLogs, { actionLabel } from './ComplianceAuditLogs';
import complianceAPI from '../../../services/api/complianceAPI';

jest.mock('../../../services/api/complianceAPI', () => ({
  __esModule: true,
  default: {
    getComplianceAuditLogs: jest.fn(),
    getComplianceAuditSummary: jest.fn(),
    verifyComplianceAuditTrail: jest.fn(),
    exportComplianceAuditLogs: jest.fn(),
  },
}));

const event = (over = {}) => ({
  id: 'ev1', seq: 42, at: '2026-12-01T10:00:00Z', area: 'erasure', action: 'compliance.erasure.execution_completed',
  summary: 'Erasure completed: 2 artifacts', resource_type: 'erasure_request', resource_id: 'e1', actor: 'dana', success: true,
  details: { artifacts: 2 }, ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  complianceAPI.getComplianceAuditSummary.mockResolvedValue({
    summary: { total: 7, failures: 1, by_area: { erasure: 3, retention: 4 }, actions: [], actors: [{ id: 'u1', name: 'dana' }] },
  });
});

test('actionLabel reads the last part of an action', () => {
  expect(actionLabel('compliance.retention.rule_created')).toBe('Rule created');
});

test('lists events, filters by area and opens one', async () => {
  complianceAPI.getComplianceAuditLogs.mockResolvedValue({ events: [event()], total: 1 });
  render(<ComplianceAuditLogs />);
  await userEvent.click(await screen.findByRole('button', { name: 'Erasure completed: 2 artifacts' }));
  expect(await screen.findByRole('dialog', { name: 'Erasure completed: 2 artifacts' })).toBeInTheDocument();
  expect(screen.getByText('#42')).toBeInTheDocument();
  await userEvent.keyboard('{Escape}');
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Area' }), 'retention');
  await waitFor(() => expect(complianceAPI.getComplianceAuditLogs).toHaveBeenLastCalledWith(expect.objectContaining({ area: 'retention', offset: 0 })));
});

test('pages through long trails', async () => {
  complianceAPI.getComplianceAuditLogs.mockResolvedValue({ events: [event()], total: 120 });
  render(<ComplianceAuditLogs />);
  expect(await screen.findByText('1–50 of 120')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: /Older/ }));
  await waitFor(() => expect(complianceAPI.getComplianceAuditLogs).toHaveBeenLastCalledWith(expect.objectContaining({ offset: 50 })));
});

test('verifies integrity and reports a broken chain', async () => {
  complianceAPI.getComplianceAuditLogs.mockResolvedValue({ events: [], total: 0 });
  complianceAPI.verifyComplianceAuditTrail.mockResolvedValueOnce({
    integrity: { intact: false, broken_at_seq: 17, problems: ['entry 17: hash does not match'], entries_checked: 20, checkpoints_checked: 1 },
  });
  render(<ComplianceAuditLogs />);
  await screen.findByText('No compliance activity yet.');
  await userEvent.click(screen.getByRole('button', { name: 'Verify integrity' }));
  expect(await screen.findByText('The audit log failed verification at entry 17.')).toBeInTheDocument();
  expect(screen.getByText('entry 17: hash does not match')).toBeInTheDocument();
});

test('exports what the filters show', async () => {
  complianceAPI.getComplianceAuditLogs.mockResolvedValue({ events: [], total: 0 });
  complianceAPI.exportComplianceAuditLogs.mockResolvedValue();
  render(<ComplianceAuditLogs />);
  await screen.findByText('No compliance activity yet.');
  await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Outcome' }), 'failure');
  await userEvent.click(screen.getByRole('button', { name: 'CSV' }));
  expect(complianceAPI.exportComplianceAuditLogs).toHaveBeenCalledWith(expect.objectContaining({ format: 'csv', outcome: 'failure' }));
});
