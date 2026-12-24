import React from 'react';
import { render } from '@testing-library/react';
import { useArtifactUpdates } from './useRealtime';
import realtimeService from '../services/realtimeService';

vi.mock('../services/realtimeService', () => ({
  __esModule: true,
  default: { isConnected: false, subscribe: vi.fn(() => () => {}), connect: vi.fn() },
}));

const Probe = ({ n }) => {
  useArtifactUpdates(() => {});
  return <span>{n}</span>;
};

it('subscribes once, not on every render', () => {
  realtimeService.subscribe.mockImplementation(() => () => {});
  const { rerender } = render(<Probe n={1} />);
  const calls = realtimeService.subscribe.mock.calls.length;
  expect(calls).toBe(8); // seven artifact events and the connection status
  for (let i = 2; i < 6; i++) rerender(<Probe n={i} />);
  expect(realtimeService.subscribe.mock.calls.length).toBe(calls);
});
