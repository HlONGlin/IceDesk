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

it('lets a standard user disable saved TUN with the core stopped and no active node', async () => {
  const runtime: RuntimeStatus = {
    running: false, coreReady: false, coreVersion: null, activeServerId: null,
    activeServerName: null, systemProxyMode: 'UNCHANGED', tunEnabled: false,
    controllerPort: null, lastError: null,
  };
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' },
    appSettings: { socksPort: 10808, socksEnabled: true },
    desktopSettings: { tunEnabled: true, routingProfiles: [] },
    runtimeStatus: runtime, isAdmin: false, wintunReady: false, platform: 'windows', version: 'test',
  } as unknown as Bootstrap;
  const setTun = vi.spyOn(desktop, 'setTun').mockResolvedValue(runtime);
  const restart = vi.spyOn(desktop, 'restartElevated');
  useWorkspace.getState().setData(data);
  function ConnectedStatusBar() {
    return <StatusBar data={useWorkspace(state => state.data)!} />;
  }
  render(<ConnectedStatusBar />);

  const toggle = screen.getByRole<HTMLButtonElement>('switch', { name: 'TUN' });
  expect(toggle.getAttribute('aria-checked')).toBe('true');
  expect(toggle.disabled).toBe(false);
  fireEvent.click(toggle);

  expect(setTun).toHaveBeenCalledExactlyOnceWith(false);
  await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('false'));
  expect(toggle.disabled).toBe(true);
  expect(restart).not.toHaveBeenCalled();
});
