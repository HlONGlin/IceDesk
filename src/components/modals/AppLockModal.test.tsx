// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import AppLockModal from './AppLockModal';

vi.mock('@tauri-apps/plugin-dialog', () => ({
  open: vi.fn(),
}));

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

it('discovers local apps, locks an app to Proxy Only, and saves with hot-update', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: {},
    desktopSettings: {
      coreEngineMode: 'AUTO',
      appLocksEnabled: true,
      appLockCloseConnections: true,
      appLockStrictUnknown: false,
      appLocks: [],
    },
    runtimeStatus: { running: true, tunEnabled: true, coreReady: true, coreVersion: 'IceCore 0.1.0 (Rust)', systemProxyMode: 'CLEAR' },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);

  vi.spyOn(desktop, 'listLocalApps').mockResolvedValue([
    {
      name: 'Google Chrome',
      processName: 'chrome.exe',
      path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      dir: 'C:\\Program Files\\Google\\Chrome\\Application',
      source: 'installed',
      running: true,
      pid: 4321,
      iconDataUrl: null,
    },
  ]);
  vi.spyOn(desktop, 'getAppLockStatus').mockResolvedValue({
    running: true,
    engine: 'IceCore',
    tunEnabled: true,
    systemProxyMode: 'CLEAR',
    coverage: 'full_tun',
    diagnostics: {
      policyGeneration: 2,
      enabled: true,
      activeRuleCount: 0,
      tunRunning: true,
      lookupFound: 10,
      lookupNotFound: 0,
      lookupAccessDenied: 0,
      lookupAmbiguous: 0,
      cacheHits: 8,
      cacheMisses: 2,
      lockedProxyHits: 4,
      lockedDirectHits: 1,
      lockedProxyBlocked: 0,
    },
  });
  vi.spyOn(desktop, 'getAppIcons').mockResolvedValue({});
  const saveAppLocks = vi.spyOn(desktop, 'saveAppLocks').mockImplementation(async (enabled, closeConnections, strictUnknown, rules) => ({
    snapshot: {
      ...data,
      desktopSettings: {
        ...data.desktopSettings,
        appLocksEnabled: enabled,
        appLockCloseConnections: closeConnections,
        appLockStrictUnknown: strictUnknown,
        appLocks: rules,
      },
    },
    hotUpdated: true,
    policyGeneration: 3,
    closedConnections: 2,
  }));
  const close = vi.fn();

  render(<AppLockModal data={data} onClose={close} />);

  await waitFor(() => expect(screen.getByText('Google Chrome')).toBeTruthy());
  expect(screen.getByText(i18n.t('appLockCoverageTun'))).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: i18n.t('proxy') }));
  fireEvent.click(screen.getByRole('button', { name: i18n.t('saveApply') }));

  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(saveAppLocks).toHaveBeenCalledOnce();
  const [, , , savedRules] = saveAppLocks.mock.calls[0]!;
  expect(savedRules).toHaveLength(1);
  expect(savedRules[0]!.action).toBe('PROXY');
  expect(savedRules[0]!.matchKind).toBe('PROCESS_PATH');
  expect(savedRules[0]!.target).toBe('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
});

it('detects conflicting rules for the same target and blocks saving', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: {},
    desktopSettings: {
      coreEngineMode: 'AUTO',
      appLocksEnabled: true,
      appLockCloseConnections: true,
      appLockStrictUnknown: false,
      appLocks: [
        {
          id: 'r1',
          name: 'App',
          enabled: true,
          matchKind: 'PROCESS_NAME',
          target: 'curl.exe',
          processName: 'curl.exe',
          action: 'PROXY',
          outboundTargetId: null,
          includeChildren: false,
        },
        {
          id: 'r2',
          name: 'App 2',
          enabled: true,
          matchKind: 'PROCESS_NAME',
          target: 'CURL.EXE',
          processName: 'CURL.EXE',
          action: 'DIRECT',
          outboundTargetId: null,
          includeChildren: false,
        },
      ],
    },
    runtimeStatus: { running: false, tunEnabled: false, coreReady: true, systemProxyMode: 'CLEAR' },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);

  vi.spyOn(desktop, 'listLocalApps').mockResolvedValue([]);
  vi.spyOn(desktop, 'getAppLockStatus').mockResolvedValue({
    running: false,
    engine: 'IceCore',
    tunEnabled: false,
    systemProxyMode: 'CLEAR',
    coverage: 'stopped',
    diagnostics: null,
  });
  vi.spyOn(desktop, 'getAppIcons').mockResolvedValue({});

  render(<AppLockModal data={data} onClose={vi.fn()} />);

  expect(screen.getByRole('alert').textContent).toContain(i18n.t('appLockConflictError'));
  expect((screen.getByRole('button', { name: i18n.t('saveApply') }) as HTMLButtonElement).disabled).toBe(true);
});

it('flags conflicting proxy outbound targets on the same app and disables strict unknown under Mihomo', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: {},
    desktopSettings: {
      coreEngineMode: 'MIHOMO',
      appLocksEnabled: true,
      appLockCloseConnections: true,
      appLockStrictUnknown: false,
      appLocks: [
        {
          id: 'r1',
          name: 'Chrome HK',
          enabled: true,
          matchKind: 'PROCESS_NAME',
          target: 'chrome.exe',
          processName: 'chrome.exe',
          action: 'PROXY',
          outboundTargetId: 'node:hk',
          includeChildren: false,
        },
        {
          id: 'r2',
          name: 'Chrome JP',
          enabled: true,
          matchKind: 'PROCESS_NAME',
          target: 'chrome.exe',
          processName: 'chrome.exe',
          action: 'PROXY',
          outboundTargetId: 'node:jp',
          includeChildren: false,
        },
      ],
    },
    runtimeStatus: { running: true, tunEnabled: false, coreReady: true, coreVersion: 'mihomo', systemProxyMode: 'AUTO' },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);

  vi.spyOn(desktop, 'listLocalApps').mockResolvedValue([]);
  vi.spyOn(desktop, 'getAppLockStatus').mockResolvedValue({
    running: true,
    engine: 'Mihomo',
    tunEnabled: false,
    systemProxyMode: 'AUTO',
    coverage: 'system_proxy_only',
    supportsStrictUnknown: false,
    supportsChildProcess: false,
    supportsTargetedClose: false,
    diagnostics: null,
  });
  vi.spyOn(desktop, 'getAppIcons').mockResolvedValue({});

  render(<AppLockModal data={data} onClose={vi.fn()} />);

  expect(screen.getByRole('alert').textContent).toContain(i18n.t('appLockConflictError'));
  await waitFor(() => {
    const strictSwitch = screen.getByRole<HTMLButtonElement>('switch', { name: i18n.t('appLockStrictUnknown') });
    expect(strictSwitch.disabled).toBe(true);
  });
});

it('supports direct inline node selection, Block action, and decoupled standalone elevation without Global TUN', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: {
      servers: [
        { id: 'jp-1', name: 'Japan 01', protocol: 'vless', address: 'jp.example', port: 443 },
      ],
      subscriptions: [],
      localGroups: [],
      groupOrder: [],
    },
    appSettings: {},
    desktopSettings: {
      coreEngineMode: 'AUTO',
      appLocksEnabled: true,
      appLockCloseConnections: true,
      appLockStrictUnknown: false,
      appLocks: [],
    },
    runtimeStatus: { running: false, tunEnabled: false, coreReady: true, systemProxyMode: 'UNCHANGED' },
    isAdmin: false,
    wintunReady: true,
    platform: 'windows',
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);

  vi.spyOn(desktop, 'listLocalApps').mockResolvedValue([
    {
      name: 'Cursor',
      processName: 'Cursor.exe',
      path: 'C:\\Users\\demo\\AppData\\Local\\Programs\\cursor\\Cursor.exe',
      dir: 'C:\\Users\\demo\\AppData\\Local\\Programs\\cursor',
      source: 'installed',
      running: true,
      pid: 9001,
      iconDataUrl: null,
    },
    {
      name: 'Telemetry',
      processName: 'telemetry.exe',
      path: 'C:\\Apps\\Telemetry\\telemetry.exe',
      dir: 'C:\\Apps\\Telemetry',
      source: 'installed',
      running: true,
      pid: 9002,
      iconDataUrl: null,
    },
  ]);
  vi.spyOn(desktop, 'getAppLockStatus').mockResolvedValue({
    running: false,
    proxyRunning: false,
    engine: 'IceCore',
    tunEnabled: false,
    appLockActive: false,
    appLockInterceptActive: false,
    appLockStandalone: false,
    isAdmin: false,
    wintunReady: true,
    systemProxyMode: 'UNCHANGED',
    coverage: 'needs_elevation',
    diagnostics: null,
  });
  vi.spyOn(desktop, 'getAppIcons').mockResolvedValue({});
  const restartElevated = vi.spyOn(desktop, 'restartElevated').mockResolvedValue(undefined);
  const saveAppLocks = vi.spyOn(desktop, 'saveAppLocks').mockImplementation(async (enabled, closeConnections, strictUnknown, rules) => ({
    snapshot: {
      ...data,
      desktopSettings: {
        ...data.desktopSettings,
        appLocksEnabled: enabled,
        appLockCloseConnections: closeConnections,
        appLockStrictUnknown: strictUnknown,
        appLocks: rules,
      },
    },
    hotUpdated: false,
    policyGeneration: 1,
    closedConnections: 0,
  }));
  const close = vi.fn();

  render(<AppLockModal data={data} onClose={close} />);

  await waitFor(() => expect(screen.getByText('Cursor')).toBeTruthy());
  expect(screen.getByText(i18n.t('appLockCoverageNeedsElevation'))).toBeTruthy();

  // Clicking Authorize Transparent Intercept requests Admin WITHOUT turning on Global TUN (false).
  fireEvent.click(screen.getByRole('button', { name: i18n.t('appLockEnableTransparent') }));
  const confirmModal = useWorkspace.getState().modal;
  expect(confirmModal?.name).toBe('confirm');
  if (confirmModal?.name === 'confirm') {
    await confirmModal.confirm?.();
  }
  expect(restartElevated).toHaveBeenCalledWith(false);

  // Add Cursor via Proxy, then immediately pick dedicated node "Japan 01" right on the card (no expanding!).
  const proxyButtons = screen.getAllByRole('button', { name: i18n.t('proxy') });
  fireEvent.click(proxyButtons[0]!);
  const inlinePicker = screen.getByRole('button', {
    name: i18n.t('appLockProxyTarget') + ' · Cursor: ' + i18n.t('appLockFollowActiveNode'),
  });
  fireEvent.click(inlinePicker);
  const searchBox = await screen.findByRole('combobox', { name: i18n.t('searchTargets') });
  fireEvent.change(searchBox, { target: { value: 'Japan' } });
  fireEvent.keyDown(searchBox, { key: 'Enter' });

  // Add Telemetry directly as BLOCK.
  const blockButtons = screen.getAllByRole('button', { name: i18n.t('block') });
  fireEvent.click(blockButtons[blockButtons.length - 1]!);

  fireEvent.click(screen.getByRole('button', { name: i18n.t('saveApply') }));
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  const [, , , savedRules] = saveAppLocks.mock.calls[0]!;
  expect(savedRules).toHaveLength(2);
  const cursorRule = savedRules.find(r => r.name === 'Cursor');
  const telemetryRule = savedRules.find(r => r.name === 'Telemetry');
  expect(cursorRule?.action).toBe('PROXY');
  expect(cursorRule?.outboundTargetId).toBe('node:jp-1');
  expect(telemetryRule?.action).toBe('BLOCK');
  expect(telemetryRule?.outboundTargetId).toBeNull();
});
