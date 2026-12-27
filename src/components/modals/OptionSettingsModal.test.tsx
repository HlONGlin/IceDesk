// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import OptionSettingsModal from './OptionSettingsModal';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

it('defaults to Rust and saves a different engine without changing the live architecture before apply', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { mixedPortEnabled: true, geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: { coreVersion: 'IceCore 0.1.0 (Rust)', coreReady: true, running: true, engineMode: 'RUST', activeEngine: 'IceCore', bridgeActive: true, bridgeRole: 'mihomo-outbound-bridge', bridgeReason: 'Raw YAML' },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);
  const saved = { ...data, desktopSettings: { ...data.desktopSettings, coreEngineMode: 'HYBRID' as const } };
  const saveDesktop = vi.spyOn(desktop, 'saveDesktop').mockResolvedValue(saved);
  const close = vi.fn();

  render(<OptionSettingsModal data={data} initialTab="resources" onClose={close} />);
  expect(screen.getByRole('radio', { name: i18n.t('engineRustTitle'), checked: true })).toBeTruthy();
  expect(screen.getAllByRole<HTMLInputElement>('radio').map(radio => radio.value)).toEqual(['RUST', 'HYBRID', 'MIHOMO']);
  fireEvent.click(screen.getByRole('radio', { name: i18n.t('engineHybrid') }));
  expect(screen.getByRole('radio', { name: i18n.t('engineHybrid'), checked: true })).toBeTruthy();
  const architecture = screen.getByRole('status');
  expect(architecture.textContent).toContain('IceCore 0.1.0 (Rust)');
  expect(architecture.textContent).toContain(i18n.t('bridgeMihomoOutbound'));
  expect(architecture.textContent).toContain('Raw YAML');
  expect(saveDesktop).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: i18n.t('saveApply') }));

  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(saveDesktop).toHaveBeenCalledExactlyOnceWith(saved.desktopSettings);
  expect(useWorkspace.getState().data?.desktopSettings.coreEngineMode).toBe('HYBRID');
});

it('only prompts to install an unavailable Mihomo when selected and omits stale stopped versions', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: { coreVersion: 'IceCore 0.1.0 (Rust)', coreReady: false, running: false },
  } as unknown as Bootstrap;
  render(<OptionSettingsModal data={data} initialTab="resources" onClose={vi.fn()} />);
  const architecture = screen.getByRole('status');
  expect(architecture.textContent).not.toContain(data.runtimeStatus.coreVersion);
  expect(architecture.textContent).not.toContain(i18n.t('engineMihomoInstallHint'));
  fireEvent.click(screen.getByRole('radio', { name: i18n.t('engineMihomoTitle') }));
  expect(architecture.textContent).toContain(i18n.t('engineMihomoInstallHint'));
});

it('lets users enable and reorder toolbar shortcuts before saving', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { mixedPortEnabled: true, geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: { coreVersion: 'IceCore 0.1.0 (Rust)', coreReady: true },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);
  const saved = { ...data, desktopSettings: { ...data.desktopSettings, navShortcuts: ['appLock', 'reload'] } };
  const saveDesktop = vi.spyOn(desktop, 'saveDesktop').mockResolvedValue(saved as Bootstrap);

  render(<OptionSettingsModal data={data} initialTab="appearance" onClose={vi.fn()} />);
  const reload = screen.getByRole('checkbox', { name: i18n.t('shortcutReload') });
  const appLock = screen.getByRole('checkbox', { name: i18n.t('shortcutAppLock') });
  expect((reload as HTMLInputElement).checked).toBe(true);
  expect((appLock as HTMLInputElement).checked).toBe(false);

  fireEvent.click(appLock);
  fireEvent.click(screen.getByRole('button', { name: `${i18n.t('moveUp')} ${i18n.t('shortcutAppLock')}` }));
  fireEvent.click(screen.getByRole('button', { name: i18n.t('saveApply') }));

  await waitFor(() => expect(saveDesktop).toHaveBeenCalledOnce());
  expect(saveDesktop).toHaveBeenCalledWith(expect.objectContaining({ navShortcuts: ['appLock', 'reload'] }));
});

it('prompts to install Mihomo when mihomoCoreReady is false even while Rust is ready, and shows active bridgeVersion only', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { coreEngineMode: 'RUST', geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: {
      coreVersion: 'IceCore 0.2.0 (Rust)', coreReady: true, mihomoCoreReady: false, running: true,
      engineMode: 'RUST', activeEngine: 'IceCore', bridgeActive: false, bridgeVersion: 'v1.19.99',
    },
  } as unknown as Bootstrap;
  render(<OptionSettingsModal data={data} initialTab="resources" onClose={vi.fn()} />);
  const architecture = screen.getByRole('status');
  expect(architecture.textContent).not.toContain('v1.19.99');
  fireEvent.click(screen.getByRole('radio', { name: i18n.t('engineHybrid') }));
  expect(architecture.textContent).toContain(i18n.t('engineHybridBridgeHint'));
  fireEvent.click(screen.getByRole('radio', { name: i18n.t('engineMihomoTitle') }));
  expect(architecture.textContent).toContain(i18n.t('engineMihomoInstallHint'));
});

it('keeps the modal open and resets the save button after a failed save', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { mixedPortEnabled: true, geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: { coreVersion: 'IceCore 0.1.0 (Rust)', coreReady: true },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);
  vi.spyOn(desktop, 'saveDesktop').mockRejectedValue('TunApplyFailed: access denied');
  const close = vi.fn();

  render(<OptionSettingsModal data={data} initialTab="resources" onClose={close} />);
  const save = screen.getByRole<HTMLButtonElement>('button', { name: i18n.t('saveApply') });
  fireEvent.click(screen.getByRole('radio', { name: i18n.t('engineMihomoTitle') }));
  fireEvent.click(save);

  await waitFor(() => expect(save.disabled).toBe(false));
  expect(save.textContent).toContain(i18n.t('saveApply'));
  expect(close).not.toHaveBeenCalled();
});

