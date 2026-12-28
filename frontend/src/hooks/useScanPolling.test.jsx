import { act, renderHook } from '@testing-library/react';
import { SCAN_POLL_MS, useScanPolling } from './useScanPolling';

const wait = (ms) => act(() => vi.advanceTimersByTimeAsync(ms));
const show = (state) => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: state });
  document.dispatchEvent(new Event('visibilitychange'));
};

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  delete document.visibilityState;
});

test('asks only while a scan is active', async () => {
  const refresh = vi.fn(async () => {});
  const { rerender, unmount } = renderHook(({ active }) => useScanPolling(active, refresh), { initialProps: { active: false } });
  await wait(SCAN_POLL_MS * 3);
  expect(refresh).not.toHaveBeenCalled();
  rerender({ active: true });
  await wait(SCAN_POLL_MS * 2);
  expect(refresh).toHaveBeenCalledTimes(2);
  rerender({ active: false });
  await wait(SCAN_POLL_MS * 3);
  expect(refresh).toHaveBeenCalledTimes(2);
  unmount();
});

test('goes on after an error and never asks twice at once', async () => {
  let answer;
  const refresh = vi.fn()
    .mockRejectedValueOnce(new Error('offline'))
    .mockImplementation(() => new Promise((resolve) => { answer = resolve; }));
  renderHook(() => useScanPolling(true, refresh));
  await wait(SCAN_POLL_MS * 2);
  expect(refresh).toHaveBeenCalledTimes(2);
  await wait(SCAN_POLL_MS * 5);
  expect(refresh).toHaveBeenCalledTimes(2);
  answer();
  await wait(SCAN_POLL_MS);
  expect(refresh).toHaveBeenCalledTimes(3);
});

test('rests while the page is hidden and asks at once when it is back', async () => {
  const refresh = vi.fn(async () => {});
  renderHook(() => useScanPolling(true, refresh));
  show('hidden');
  await wait(SCAN_POLL_MS * 3);
  expect(refresh).not.toHaveBeenCalled();
  show('visible');
  await wait(0);
  expect(refresh).toHaveBeenCalledTimes(1);
});
