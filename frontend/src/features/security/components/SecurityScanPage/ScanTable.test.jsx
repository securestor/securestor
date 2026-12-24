import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import { ScanTable } from './ScanTable';

jest.mock('../../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
jest.mock('../../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: jest.fn() }) }));

test('lists scans by artifact, without their IDs', () => {
  const scan = {
    id: 'b7c0e3a2-1111-2222-3333-444444444444', artifact_id: 'a1', artifact_name: 'lodash', artifact_version: '4.17.4',
    status: 'completed', scan_type: 'full', priority: 'normal', started_at: '2026-12-22T10:00:00Z', duration: 28,
  };
  const onViewDetails = jest.fn();
  const { container } = render(<ScanTable scans={[scan]} loading={false} onViewDetails={onViewDetails} onRefresh={() => {}} />);
  expect(container).not.toHaveTextContent('b7c0e3a2');
  const headers = screen.getAllByRole('columnheader');
  expect(headers[0]).toHaveTextContent('table.artifact');
  expect(container.querySelectorAll('tbody td')).toHaveLength(headers.length);
  fireEvent.click(screen.getAllByText('table.view')[0]);
  expect(onViewDetails).toHaveBeenCalledWith(scan);
});

test('shortens long names and versions, and never shows an ID instead', () => {
  const base = { status: 'completed', scan_type: 'full', priority: 'normal', started_at: '2026-12-22T10:00:00Z', duration: 28 };
  const long = { ...base, id: 's1', artifact_id: 'a1', artifact_name: 'n'.repeat(255), artifact_version: '9'.repeat(255) };
  const bare = { ...base, id: 's2', artifact_id: 'c1d2e3f4-1111-2222-3333-444444444444' };
  const { container } = render(<ScanTable scans={[long, bare]} loading={false} onViewDetails={() => {}} onRefresh={() => {}} />);
  expect(container).not.toHaveTextContent('n'.repeat(61));
  expect(container).not.toHaveTextContent('9'.repeat(33));
  expect(screen.getAllByTitle(long.artifact_version).length).toBeGreaterThan(0);
  expect(container).not.toHaveTextContent('c1d2e3f4');
  expect(screen.getAllByText('table.unknownArtifact').length).toBeGreaterThan(0);
});
