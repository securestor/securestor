import React from 'react';
import { render, screen, fireEvent, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { SecurityToolsManagement } from '../SecurityToolsManagement';
import securityToolsService from '../services/securityToolsService';
import workflowService from '../services/workflowService';

jest.mock('../services/securityToolsService', () => {
  const service = { list: jest.fn(), healthCheck: jest.fn(), settings: jest.fn() };
  return { __esModule: true, default: service, securityToolsService: service };
});
jest.mock('../services/workflowService', () => {
  const service = { list: jest.fn() };
  return { __esModule: true, default: service, workflowService: service };
});
jest.mock('./WorkflowsTab', () => ({ WorkflowsTab: () => null }));

const tools = [
  {
    id: 'syft-grype', name: 'Syft/Grype', status: 'healthy', supported_types: ['npm', 'docker'], workflows: ['npm'],
    programs: [{ name: 'syft', version: '1.57.2' }, { name: 'grype' }], usage: { scans_30d: 42, last_used: '2026-12-22T10:00:00Z' },
  },
  { id: 'helm', name: 'Helm Chart Scanner', status: 'healthy', supported_types: ['helm'], workflows: [], programs: [], usage: { scans_30d: 0 } },
  { id: 'trivy', name: 'Trivy', status: 'missing', message: 'Not installed on this server, so scans skip it', supported_types: [], workflows: [], programs: [{ name: 'trivy' }], usage: {} },
];

beforeEach(() => {
  securityToolsService.list.mockResolvedValue({ tools, summary: { scans_24h: 5, scans_30d: 61, avg_scan_seconds: 24.5 } });
  securityToolsService.settings.mockResolvedValue([
    { title: 'Download gate', items: [{ label: 'High findings allowed', value: 'No limit', key: 'DOWNLOAD_GATE_MAX_HIGH' }] },
  ]);
  workflowService.list.mockResolvedValue({ workflows: [], system: [{ id: 'system:npm' }] });
});

const card = (name) => screen.getByRole('heading', { name }).closest('li');

test('shows the real scanners, their versions and usage', async () => {
  render(<SecurityToolsManagement />);
  await screen.findByRole('heading', { name: 'Syft/Grype' });
  expect(card('Syft/Grype')).toHaveTextContent('syft 1.57.2, grype (version unknown)');
  expect(card('Syft/Grype')).toHaveTextContent('42');
  expect(card('Helm Chart Scanner')).toHaveTextContent('Part of SecureStor');
  expect(card('Trivy')).toHaveTextContent('Not installed on this server');
  expect(card('Trivy')).toHaveTextContent('Needstrivy');
  expect(within(card('Trivy')).queryByRole('button')).toBeNull();
  expect(screen.getByText('2 installed')).toBeInTheDocument();
  expect(screen.getByText('61 in the last 30 days')).toBeInTheDocument();
  expect(screen.getByText('24.5s')).toBeInTheDocument();
  expect(screen.queryByText('Tool Catalog')).toBeNull();
  expect(screen.queryByRole('button', { name: /enable|disable|configure|^install( |$)/i })).toBeNull();
});

test('filters scanners by artifact type', async () => {
  render(<SecurityToolsManagement />);
  await screen.findByRole('heading', { name: 'Syft/Grype' });
  fireEvent.change(screen.getByLabelText('Filter scanners'), { target: { value: 'helm' } });
  expect(screen.queryByRole('heading', { name: 'Syft/Grype' })).toBeNull();
  expect(card('Helm Chart Scanner')).toBeInTheDocument();
});

test('a check lists what passed and failed, and shows errors', async () => {
  securityToolsService.healthCheck
    .mockResolvedValueOnce({ checks: [{ name: 'syft starts', passed: true }, { name: 'grype starts', passed: false, message: 'exit status 3' }] })
    .mockRejectedValueOnce(new Error('Another health check is running.'));
  render(<SecurityToolsManagement />);
  const button = await screen.findByRole('button', { name: 'Check Syft/Grype' });
  fireEvent.click(button);
  expect(await screen.findByText('Failed: grype starts (exit status 3)')).toBeInTheDocument();
  expect(securityToolsService.healthCheck).toHaveBeenCalledWith('syft-grype');
  fireEvent.click(button);
  expect(await screen.findByText('Another health check is running.')).toBeInTheDocument();
});

test('settings show the values from the server and recover from an error', async () => {
  securityToolsService.settings.mockRejectedValueOnce(new Error('No response from the server.'));
  render(<SecurityToolsManagement />);
  fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Try again' }));
  const group = await screen.findByRole('region', { name: 'Download gate' });
  expect(group).toHaveTextContent('High findings allowed');
  expect(group).toHaveTextContent('DOWNLOAD_GATE_MAX_HIGH');
  expect(group).toHaveTextContent('No limit');
});
