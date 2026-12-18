// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap, RuntimeStatus } from '../../types/ipc';
import StatusBar from './StatusBar';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

const stopped: RuntimeStatus = {
  running: false, coreReady: false, coreVersion: null, activeServerId: null,
  activeServerName: null, systemProxyMode: 'UNCHANGED', tunEnabled: false,
  controllerPort: null, lastError: null,
};
const running: RuntimeStatus = { ...stopped, running: true, coreReady: true, activeServerId: 'one' };

function renderStatus(runtime: RuntimeStatus, savedTun: boolean, isAdmin: boolean) {
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL', selectedId: runtime.activeServerId },
    appSettings: { socksPort: 10808, socksEnabled: true },
    desktopSettings: { tunEnabled: savedTun, routingProfiles: [] },
    runtimeStatus: runtime, isAdmin, wintunReady: false, platform: 'windows', version: 'test',
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);
  function ConnectedStatusBar() {
    return <StatusBar data={useWorkspace(state => state.data)!} />;
  }
  render(<ConnectedStatusBar />);
  return screen.getByRole<HTMLButtonElement>('switch', { name: 'TUN' });
}

it('shows TUN as off after startup fails and lets a standard user clear the saved setting', async () => {
  const setTun = vi.spyOn(desktop, 'setTun').mockResolvedValue(stopped);
  const restart = vi.spyOn(desktop, 'restartElevated');
  const toggle = renderStatus({ ...stopped, lastError: 'TunStartupTimeout' }, true, false);
  expect(toggle.getAttribute('aria-checked')).toBe('false');
  expect(toggle.disabled).toBe(true);
  fireEvent.keyDown(screen.getByRole('button', { name: 'TUN' }), { key: 'Enter' });
  fireEvent.click(await screen.findByRole('menuitem', { name: '关闭已保存的 TUN 设置' }));

  expect(setTun).toHaveBeenCalledExactlyOnceWith(false);
  await waitFor(() => expect(screen.queryByRole('button', { name: 'TUN' })).toBeNull());
  expect(restart).not.toHaveBeenCalled();
});

it('uses the backend result to enable TUN even when bootstrap reports no elevation or Wintun', async () => {
  const setTun = vi.spyOn(desktop, 'setTun').mockResolvedValue({ ...running, tunEnabled: true });
  const restart = vi.spyOn(desktop, 'restartElevated');
  const toggle = renderStatus(running, true, false);
  expect(toggle.getAttribute('aria-checked')).toBe('false');
  fireEvent.click(toggle);

  expect(setTun).toHaveBeenCalledExactlyOnceWith(true);
  await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('true'));
  expect(useWorkspace.getState().modal).toBeUndefined();
  expect(restart).not.toHaveBeenCalled();
});

it('requests Windows elevation when the backend reports it is needed', async () => {
  vi.spyOn(desktop, 'setTun').mockRejectedValue('TunNeedsElevation');
  const restart = vi.spyOn(desktop, 'restartElevated').mockResolvedValue(undefined);
  const toggle = renderStatus(running, false, true);
  fireEvent.click(toggle);

  await waitFor(() => expect(useWorkspace.getState().modal?.name).toBe('confirm'));
  expect(toggle.getAttribute('aria-checked')).toBe('false');
  expect(restart).not.toHaveBeenCalled();
  await useWorkspace.getState().modal?.confirm?.();
  expect(restart).toHaveBeenCalledExactlyOnceWith(true);
});

it.each([
  ['IceCore 0.1.0 (Rust)', 'IceCore'],
  ['v1.19.34', 'Mihomo'],
])('shows the running engine for %s and opens its settings', (version, engine) => {
  renderStatus({ ...running, coreVersion: version }, false, false);
  const badge = screen.getByRole('button', { name: new RegExp(engine) });
  expect(badge.textContent).toBe(engine);
  expect(badge.title).toBe(version);
  fireEvent.click(badge);
  expect(useWorkspace.getState().modal).toEqual({ name: 'options', tab: 'resources' });
});

it('hides the engine badge while the core is stopped, even with a cached version', () => {
  renderStatus({ ...stopped, coreVersion: 'IceCore 0.1.0 (Rust)' }, false, false);
  expect(screen.queryByRole('button', { name: /IceCore/ })).toBeNull();
});
