import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { ToastProvider, useToast } from './ToastContext';

vi.mock('../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));

let toast;
const Grab = () => { toast = useToast(); return null; };

beforeEach(() => {
  vi.useFakeTimers();
  render(<ToastProvider><Grab /></ToastProvider>);
});
afterEach(() => vi.useRealTimers());

it('shows two messages of the same moment and closes only one', () => {
  act(() => { toast.showDeleted('"a" deleted'); toast.showSuccess('saved'); });
  fireEvent.click(screen.getAllByRole('button', { name: 'buttons.close' })[0]);
  expect(screen.queryByText('"a" deleted')).not.toBeInTheDocument();
  expect(screen.getByText('saved')).toBeInTheDocument();
});

it('does not start the time again when another message comes', () => {
  act(() => toast.showSuccess('first'));
  act(() => { vi.advanceTimersByTime(4000); });
  act(() => toast.showSuccess('second'));
  act(() => { vi.advanceTimersByTime(1500); });
  expect(screen.queryByText('first')).not.toBeInTheDocument();
  expect(screen.getByText('second')).toBeInTheDocument();
});

it('stays while it is under the mouse, and announces failures', () => {
  act(() => toast.showError('it failed'));
  const box = screen.getByRole('alert');
  fireEvent.mouseEnter(box);
  act(() => { vi.advanceTimersByTime(60000); });
  expect(box).toBeInTheDocument();
  fireEvent.mouseLeave(box);
  act(() => { vi.advanceTimersByTime(10000); });
  expect(box).not.toBeInTheDocument();
});
