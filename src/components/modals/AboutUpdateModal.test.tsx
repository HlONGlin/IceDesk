// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap } from '../../types/ipc';
import AboutUpdateModal, { safeReleasePage, projectPage } from './AboutUpdateModal';

it('limits release links to this repository', () => {
  const releases = projectPage + '/releases';
  expect(safeReleasePage(releases + '/tag/v1')).toBe(releases + '/tag/v1');
  for (const value of ['file:///example', 'https://github.com.example/', releases + '/../issues', undefined]) {
    expect(safeReleasePage(value)).toBe(releases);
  }
});

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

const baseData = {
  store: { servers: [], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' },
  desktopSettings: { visibleColumns: ['alias'], columnWidths: {} },
  appSettings: {},
  runtimeStatus: { running: true, coreReady: true, coreVersion: 'v1.19.34', activeServerId: 'n1', activeServerName: '香港1(ay)' },
  isAdmin: false,
  wintunReady: true,
  platform: 'windows',
  version: '0.1.4',
} as unknown as Bootstrap;

it('shows proxy-accelerated route banner and live update progress stepper with speed and percentage', async () => {
  await i18n.changeLanguage('zh-CN');
  vi.spyOn(desktop, 'geoStatus').mockResolvedValue([
    { name: 'geoip.dat', bytes: 16_676_025, modifiedAt: 1_764_900_000 },
    { name: 'geosite.dat', bytes: 4_354_462, modifiedAt: 1_764_900_000 },
    { name: 'country.mmdb', bytes: 7_657_441, modifiedAt: 1_764_900_000 },
  ]);
  useWorkspace.setState({
    runtime: baseData.runtimeStatus,
    updateProgress: {
      target: 'geo',
      stage: 'downloading',
      item: 'geoip.dat',
      viaProxy: true,
      downloaded: 18_500_000,
      total: 28_687_928,
      speedBps: 12_800_000,
      completedFiles: 2,
      totalFiles: 3,
      done: false,
    },
  });

  render(<AboutUpdateModal data={baseData} onClose={() => {}} />);

  expect(screen.getAllByText(/代理加速/).length).toBeGreaterThanOrEqual(2);
  expect(screen.getByText(/香港1\(ay\)/)).toBeDefined();
  expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('58');
  expect(screen.getByText('58%')).toBeDefined();
  expect(screen.getByText('2/3')).toBeDefined();
  expect((await screen.findAllByText('geoip.dat')).length).toBeGreaterThanOrEqual(1);

  act(() => {
    useWorkspace.setState({
      updateProgress: {
        target: 'geo',
        stage: 'done',
        item: 'geoip.dat · geosite.dat · country.mmdb',
        viaProxy: true,
        downloaded: 28_687_928,
        total: 28_687_928,
        speedBps: 0,
        completedFiles: 3,
        totalFiles: 3,
        done: true,
      },
    });
  });
  expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('100');
  expect(screen.getByText('更新已完成')).toBeDefined();
});

it('offers one-click in-app IceDesk update button and renders app update progress', async () => {
  await i18n.changeLanguage('zh-CN');
  vi.spyOn(desktop, 'geoStatus').mockResolvedValue([]);
  const updateApp = vi.spyOn(desktop, 'updateApp').mockResolvedValue('v0.1.6');
  useWorkspace.setState({
    runtime: baseData.runtimeStatus,
    release: {
      version: 'v0.1.6',
      releasePage: 'https://github.com/HlONGlin/IceDesk/releases/tag/v0.1.6',
      notes: 'Fix TUN speedtest',
    },
    updateProgress: {
      target: 'app',
      stage: 'downloading',
      item: 'IceDesk_0.1.6_x64-portable.zip',
      viaProxy: true,
      downloaded: 20_000_000,
      total: 40_000_000,
      speedBps: 10_000_000,
      completedFiles: 0,
      totalFiles: 1,
      done: false,
    },
  });

  render(<AboutUpdateModal data={baseData} onClose={() => {}} />);

  expect(screen.getByText('IceDesk 应用')).toBeDefined();
  expect(screen.getByText('IceDesk_0.1.6_x64-portable.zip')).toBeDefined();
  const btn = screen.getByRole('button', { name: '立即更新' });
  await act(async () => {
    fireEvent.click(btn);
  });
  expect(updateApp).toHaveBeenCalledTimes(1);
});
