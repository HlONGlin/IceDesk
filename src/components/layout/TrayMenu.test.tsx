// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import TrayMenu, { type MenuData } from './TrayMenu';

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke }));
vi.mock('@tauri-apps/api/webviewWindow', () => ({
  getCurrentWebviewWindow: () => ({ listen: async () => () => {}, setTheme: async () => {} }),
}));

const entry = (id: string, label: string, items: MenuData['groups'][number] = []) =>
  ({ id, label, items, current: null, checked: null, enabled: true });

const data: MenuData = {
  language: 'en', theme: 'MINT_GREEN', nightMode: 'DISABLED', textSize: 'MEDIUM',
  running: false, appLockStandalone: true, coreReady: true, activeEngine: 'Mihomo',
  groups: [[entry('routes', 'Routing', [entry('route:default', 'Bypass mainland China')]), entry('profiles', 'Profiles')]],
  nodes: [{ id: 'node:tokyo', name: 'Tokyo', protocol: 'SS', latencyMs: 42, groupId: 'group:', selected: true }],
};

beforeEach(() => {
  invoke.mockResolvedValue(undefined);
  vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it('shows standalone App Lock and keeps the complete accessible name for the short route label', async () => {
  render(<TrayMenu initialStatePromise={Promise.resolve(data)} />);
  expect((await screen.findByText('App Lock only')).parentElement?.title).toContain('Mihomo');
  const route = screen.getByRole('button', { name: 'Bypass mainland China' });
  expect(route.textContent).toBe('Bypass CN');
  expect(route.title).toBe('Bypass mainland China');
  expect(screen.getByRole('button', { name: 'Start core' }).getAttribute('aria-pressed')).toBe('false');
});

it('focuses the first matching node on ArrowDown and activates that node on Enter', async () => {
  render(<TrayMenu initialStatePromise={Promise.resolve(data)} />);
  fireEvent.keyDown(await screen.findByRole('button', { name: /^Node/ }), { key: 'Enter' });
  const search = await screen.findByRole('searchbox');
  fireEvent.change(search, { target: { value: 'Tokyo' } });
  fireEvent.keyDown(search, { key: 'ArrowDown' });
  expect(document.activeElement).toBe(screen.getByRole('menuitem', { name: /Tokyo/ }));
  search.focus();
  fireEvent.keyDown(search, { key: 'Enter' });
  expect(invoke).toHaveBeenCalledWith('tray_menu_action', { id: 'node:tokyo' });
});

it('shows degraded standalone App Lock and marks hero latency as cached when stopped', async () => {
  const degraded: MenuData = {
    ...data,
    running: false,
    appLockStandalone: true,
    appLockInterceptActive: false,
    activeLatencyMs: 65,
  };
  render(<TrayMenu initialStatePromise={Promise.resolve(degraded)} />);
  expect(await screen.findByText('Inactive')).toBeTruthy();
  expect(screen.getByText('65ms').classList.contains('is-cached')).toBe(true);
});
