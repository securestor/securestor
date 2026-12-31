import React from 'react';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import AuditLogs from './AuditLogs';
import { auditAPI } from '../services/api/auditAPI';

vi.mock('../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../services/api/auditAPI', () => ({ auditAPI: { getAuditLogs: vi.fn(), getAuditStats: vi.fn() } }));

const numbers = () => within(screen.getByRole('navigation', { name: 'Pagination' }))
  .getAllByRole('button').map((b) => b.textContent).filter(Boolean);

test('shows every page number once', async () => {
  auditAPI.getAuditStats.mockResolvedValue({});
  auditAPI.getAuditLogs.mockImplementation(async ({ page, limit }) => ({ logs: [], total: limit * 9, page, limit }));
  render(<AuditLogs />);
  await screen.findByRole('navigation', { name: 'Pagination' });
  expect(numbers()).toEqual(['1', '2', '3', '4', '5']);

  userEvent.click(screen.getByRole('button', { name: '5' }));
  await screen.findByRole('button', { name: '7' });
  expect(numbers()).toEqual(['3', '4', '5', '6', '7']);
  expect(auditAPI.getAuditLogs).toHaveBeenLastCalledWith(expect.objectContaining({ page: 5 }));
});
