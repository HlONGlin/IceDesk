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

it('defaults older settings to Auto and saves the selected engine with the desktop settings', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [] },
    appSettings: { logRetentionDays: 7 },
    desktopSettings: { mixedPortEnabled: true, geoUpdateIntervalHours: 24, geoSourceMirror: '' },
    runtimeStatus: { coreVersion: 'IceCore 0.1.0 (Rust)', coreReady: true },
  } as unknown as Bootstrap;
  useWorkspace.getState().setData(data);
  const saved = { ...data, desktopSettings: { ...data.desktopSettings, coreEngineMode: 'NATIVE' as const } };
  const saveDesktop = vi.spyOn(desktop, 'saveDesktop').mockResolvedValue(saved);
  const close = vi.fn();

  render(<OptionSettingsModal data={data} initialTab="resources" onClose={close} />);
  const engine = screen.getByRole<HTMLSelectElement>('combobox', { name: i18n.t('coreEngineMode') });
  expect(engine.value).toBe('AUTO');
  expect([...engine.options].map(option => option.value)).toEqual(['AUTO', 'NATIVE', 'MIHOMO']);
  fireEvent.change(engine, { target: { value: 'NATIVE' } });
  expect(saveDesktop).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: i18n.t('saveApply') }));

  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(saveDesktop).toHaveBeenCalledExactlyOnceWith(saved.desktopSettings);
  expect(useWorkspace.getState().data?.desktopSettings.coreEngineMode).toBe('NATIVE');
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

