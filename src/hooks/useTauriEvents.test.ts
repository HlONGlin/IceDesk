// @vitest-environment jsdom
import { cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { desktop } from '../lib/tauri';
import { useWorkspace } from '../stores/workspace';
import type { Bootstrap, RuntimeStatus } from '../types/ipc';
import { useTauriEvents } from './useTauriEvents';

const events = vi.hoisted(() => ({ listen: vi.fn() }));
vi.mock('../lib/tauri', () => ({
  isTauri: () => true,
  onEvent: events.listen,
  desktop: { bootstrap: vi.fn(), drainDeepLinks: async () => [] },
}));

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.resetAllMocks();
});

const stopped = { running: false, coreReady: false } as RuntimeStatus;
const running = { running: true, coreReady: true, tunEnabled: true } as RuntimeStatus;
const initial = { runtimeStatus: stopped } as Bootstrap;

function mount() {
  let ready!: () => void;
  let emit!: (status: RuntimeStatus) => void;
  const registered = new Promise<void>(resolve => { ready = resolve; });
  events.listen.mockImplementation(async (name, callback) => {
    if (name === 'runtime://status') {
      emit = callback;
      await registered;
    }
    return vi.fn();
  });
  const { unmount } = renderHook(useTauriEvents);
  return { ready, emit, unmount };
}

it.each([true, false])('recovers a missed startup event (listener first = %s)', async listenerFirst => {
  vi.mocked(desktop.bootstrap).mockResolvedValue({ runtimeStatus: running } as Bootstrap);
  const { ready } = mount();
  const commit = () => useWorkspace.setState({ data: initial, runtime: stopped });
  if (listenerFirst) ready();
  else commit();
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(desktop.bootstrap).not.toHaveBeenCalled();
  if (listenerFirst) commit();
  else ready();
  await waitFor(() => expect(useWorkspace.getState().runtime).toBe(running));
  expect(useWorkspace.getState().data).toBe(initial);
  expect(desktop.bootstrap).toHaveBeenCalledTimes(1);
});

it.each(['event', 'unmount'])('ignores a late reconciliation after %s', async reason => {
  let finish!: (value: Bootstrap) => void;
  const pending = new Promise<Bootstrap>(resolve => { finish = resolve; });
  vi.mocked(desktop.bootstrap).mockReturnValue(pending);
  useWorkspace.setState({ data: initial, runtime: stopped });
  const { ready, emit, unmount } = mount();
  ready();
  await waitFor(() => expect(desktop.bootstrap).toHaveBeenCalledOnce());
  if (reason === 'event') emit(running);
  else unmount();
  finish({ runtimeStatus: { ...running, tunEnabled: false } } as Bootstrap);
  await pending;
  expect(useWorkspace.getState().runtime).toBe(reason === 'event' ? running : stopped);
});

it('fetches fresh runtime on resume and preserves intervening events', async () => {
  const data = { ...initial, desktopSettings: {} } as Bootstrap;
  useWorkspace.setState({ data, runtime: stopped });
  const bootstrap = vi.mocked(desktop.bootstrap).mockResolvedValue(data);
  const { ready, emit } = mount();
  ready();
  await waitFor(() => expect(bootstrap).toHaveBeenCalledOnce());
  const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
  try {
    document.dispatchEvent(new Event('visibilitychange'));
    expect(bootstrap).toHaveBeenCalledOnce();
    hidden.mockReturnValue(false);
    bootstrap.mockResolvedValueOnce({ ...data, runtimeStatus: running });
    document.dispatchEvent(new Event('visibilitychange'));
    await waitFor(() => expect(useWorkspace.getState().runtime).toBe(running));
    document.dispatchEvent(new Event('visibilitychange'));
    const newer = { ...running, tunEnabled: false };
    emit(newer);
    await Promise.resolve();
    expect(bootstrap).toHaveBeenCalledTimes(3);
    expect(bootstrap).toHaveBeenLastCalledWith(true);
    expect(useWorkspace.getState().runtime).toBe(newer);
  } finally {
    hidden.mockRestore();
  }
});
