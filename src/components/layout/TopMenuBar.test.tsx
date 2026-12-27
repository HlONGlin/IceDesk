// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import i18n from '../../i18n';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import TopMenuBar from './TopMenuBar';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
});

it('renders configured toolbar shortcuts in order and keeps the floating-ball menu item text-only', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], selectedId: null, subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { theme: 'LIGHT_BLUE', nightMode: 'FOLLOW_SYSTEM' },
    desktopSettings: { layoutMode: 'HORIZONTAL', coreEngineMode: 'HYBRID', navShortcuts: ['dns', 'reload'] },
    runtimeStatus: { running: false, coreReady: true, appLockStandalone: true },
    platform: 'windows',
    isAdmin: false,
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);

  render(<TopMenuBar data={data} />);

  expect(screen.getByText(i18n.t('standaloneRunning'))).toBeTruthy();
  expect(screen.queryByText(i18n.t('stopped'))).toBeNull();
  expect(screen.getByText('IceCore')).toBeTruthy();
  act(() => useWorkspace.setState({ runtime: {
    ...data.runtimeStatus, running: true, appLockStandalone: false, activeEngine: 'Hybrid',
    bridgeActive: true, bridgeRole: 'hybrid-compat-pool', bridgeReason: 'Clash overrides',
  } }));
  expect(screen.getByText('Hybrid').title).toContain('Clash overrides');
  expect(screen.getByRole('img', { name: i18n.t('bridgeHybridPool') })).toBeTruthy();
  const nav = screen.getByRole('navigation', { name: i18n.t('workspace') });
  const shortcutButtons = within(nav).getAllByRole('button').slice(-2);
  expect(shortcutButtons.map(button => button.textContent)).toEqual([i18n.t('dns'), i18n.t('reload')]);

  fireEvent.keyDown(within(nav).getByRole('button', { name: new RegExp(i18n.t('settings')) }), { key: 'Enter' });
  const floatingBallItem = await screen.findByRole('menuitem', { name: i18n.t('floatingBall') });
  expect(floatingBallItem.querySelector('svg')).toBeNull();
});
