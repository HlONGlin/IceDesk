// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap, ClashConnection } from '../../types/ipc';
import ConnectionsView from './ConnectionsView';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

it('keeps one fixed-height row group and resolves the correct connection after virtual scrolling', async () => {
  await i18n.changeLanguage('en');
  vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(192);
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(192);
  vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockReturnValue(3232);
  vi.spyOn(desktop, 'showConnections').mockResolvedValue(undefined);
  const disconnect = vi.spyOn(desktop, 'disconnect').mockResolvedValue(undefined);
  const connections = Array.from({ length: 100 }, (_, index): ClashConnection => ({
    id: String(index),
    metadata: { host: 'host-' + index + '.test', destinationPort: '443', network: 'tcp', type: 'Mixed' },
    upload: 0, download: 0, start: '2026-01-01T00:00:00Z', chains: [], rule: 'MATCH', rulePayload: '',
  }));
  useWorkspace.setState({ connections: { connections, uploadTotal: 0, downloadTotal: 0 } });
  const data = { desktopSettings: {} } as Bootstrap;

  const { container } = render(<ConnectionsView data={data} running />);
  const table = screen.getByRole('table', { name: i18n.t('connections') });
  const viewport = container.querySelector<HTMLElement>('.inspector-scroll')!;
  const body = within(table).getAllByRole('rowgroup')[1]!;
  expect(table.getAttribute('aria-rowcount')).toBe('101');
  expect(body.style.height).toBe('3200px');
  expect(within(body).getAllByRole('row').length).toBeLessThan(20);

  viewport.scrollTop = 32 * 70;
  fireEvent.scroll(viewport);
  const host = await within(body).findByRole('button', { name: 'host-70.test:443' });
  const row = host.closest<HTMLElement>('[role="row"]')!;
  expect(row.style.transform).toBe('translateY(2240px)');
  expect(row.getAttribute('aria-rowindex')).toBe('72');
  expect(body.style.height).toBe('3200px');

  fireEvent.click(host);
  expect(host.getAttribute('aria-expanded')).toBe('true');
  expect(screen.getByText('host-70.test')).toBeDefined();
  fireEvent.contextMenu(host);
  fireEvent.click(await screen.findByRole('menuitem', { name: i18n.t('disconnect') }));
  expect(disconnect).toHaveBeenCalledExactlyOnceWith('70');

  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'host-70.test' } });
  expect(table.getAttribute('aria-rowcount')).toBe('2');
  expect(body.style.height).toBe('32px');
});


it('queues quick locks against the latest saved rules and warns for name matching', async () => {
  await i18n.changeLanguage('en');
  vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(192);
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(192);
  vi.spyOn(desktop, 'showConnections').mockResolvedValue(undefined);
  const data = { store: { servers: [] }, desktopSettings: { appLocks: [] } } as unknown as Bootstrap;
  const connections = ['first', 'second'].map((id, index): ClashConnection => ({
    id, metadata: { host: id, network: 'tcp', type: 'Mixed', process: id + '.exe',
      processPath: index ? 'C:/second.exe' : '' },
    upload: 0, download: 0, start: '2026-01-01T00:00:00Z', chains: [], rule: 'MATCH', rulePayload: '',
  }));
  useWorkspace.setState({ data, connections: { connections, uploadTotal: 0, downloadTotal: 0 } });
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  const save = vi.spyOn(desktop, 'saveAppLocks').mockImplementation(async (_enabled, _close, _strict, rules) => {
    await pending;
    return { snapshot: { ...data, desktopSettings: { ...data.desktopSettings, appLocks: rules } },
      hotUpdated: true, policyGeneration: 1, closedConnections: 0 };
  });
  render(<ConnectionsView data={data} running />);
  for (const name of ['first', 'second']) {
    fireEvent.contextMenu(await screen.findByRole('button', { name }));
    const menu = await screen.findByRole('menuitem', { name: i18n.t('appLockThisApp') });
    fireEvent.keyDown(menu, { key: 'ArrowRight' });
    fireEvent.click(await screen.findByRole('menuitem', { name: i18n.t('appLockDirectOnly') }));
  }
  expect(save).toHaveBeenCalledOnce();
  release();
  await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
  expect(save.mock.calls[1]![3].map(rule => rule.target)).toEqual(['C:/second.exe', 'first.exe']);
  expect(useWorkspace.getState().toasts[0]?.detail).toContain(i18n.t('lockNameWarning'));
});
