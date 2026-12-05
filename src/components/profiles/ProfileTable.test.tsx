// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, expect, it, vi } from 'vitest';
import { useKeyboardShortcuts } from '../../hooks/useKeyboardShortcuts';
import i18n from '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap, TestProgress } from '../../types/ipc';
import type { ServerProfile, ServerStore } from '../../types/models';
import WorkspaceModals from '../modals/WorkspaceModals';
import ProfileTable from './ProfileTable';
import { runTest } from './profileActions';

const originalScrollTo = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollTo');

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
  if (originalScrollTo) Object.defineProperty(Element.prototype, 'scrollTo', originalScrollTo);
  else Reflect.deleteProperty(Element.prototype, 'scrollTo');
});

function renderTable(data: Bootstrap, children?: ReactNode) {
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(240);
  useWorkspace.getState().setData(data);
  function Table() {
    const current = useWorkspace(state => state.data!);
    return <ProfileTable data={current} fitRequest={0} compact />;
  }
  render(<><Table />{children}</>);
}

it('scrolls the saved node into view once, before the core resumes', async () => {
  const servers = Array.from({ length: 100 }, (_, index) => ({ id: String(index), name: 'Node ' + index } as ServerProfile));
  const data = {
    store: { servers, selectedId: '85', subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' },
    desktopSettings: { visibleColumns: ['alias'], columnWidths: {} },
    appSettings: {},
    runtimeStatus: { running: false, coreReady: true },
  } as unknown as Bootstrap;
  vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockReturnValue(3030);
  const scrollTo = vi.fn(function (this: Element, options?: ScrollToOptions | number) {
    if (typeof options === 'object') this.scrollTop = options.top ?? this.scrollTop;
  });
  Object.defineProperty(Element.prototype, 'scrollTo', { configurable: true, value: scrollTo });
  renderTable(data);
  const viewport = document.querySelector('.profile-scroll')!;
  expect(viewport.scrollTop).toBeGreaterThan(2400);
  fireEvent.scroll(viewport);
  expect((await screen.findByText('Node 85')).closest('[role="row"]')?.getAttribute('aria-selected')).toBe('true');
  scrollTo.mockClear();

  fireEvent.click(screen.getByText('Node 84'));
  act(() => useWorkspace.getState().setData({ ...data, runtimeStatus: { ...data.runtimeStatus, running: true, activeServerId: '85' } }));
  expect(useWorkspace.getState().selected).toEqual(['84']);
  expect(scrollTo).not.toHaveBeenCalled();
});

it('opens the clicked node for editing on double-click with the core stopped', async () => {
  await i18n.changeLanguage('zh-CN');
  const data = {
    store: {
      servers: [{ id: 'edge', name: 'Edge' }, { id: 'other', name: 'Other' }],
      subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
    },
    desktopSettings: { visibleColumns: ['alias'], columnWidths: {} },
    appSettings: {},
    runtimeStatus: { running: false, coreReady: true },
  } as unknown as Bootstrap;
  const activate = vi.spyOn(desktop, 'activate');
  renderTable(data);
  fireEvent.doubleClick(screen.getByText('Other'));
  expect(useWorkspace.getState().modal).toEqual({ name: 'node', id: 'other' });
  expect(activate).not.toHaveBeenCalled();
});

it('updates and sorts live traffic totals without replacing the workspace data', async () => {
  await i18n.changeLanguage('en');
  const data = {
    store: {
      servers: [
        { id: 'edge', name: 'Edge', uploadBytes: 2, downloadBytes: 6 },
        { id: 'other', name: 'Other', uploadBytes: 4, downloadBytes: 5 },
      ],
      subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
    },
    desktopSettings: { visibleColumns: ['alias', 'total'], columnWidths: {} },
    appSettings: {},
  } as unknown as Bootstrap;
  renderTable(data);
  expect(screen.getByText('2 B / 6 B')).toBeDefined();
  fireEvent.click(screen.getByRole('columnheader', { name: i18n.t('total') }).querySelector('button')!);
  expect(screen.getAllByRole('row')[1]?.textContent).toContain('Other');

  act(() => useWorkspace.setState({ trafficTotals: { edge: { uploadBytes: 12, downloadBytes: 16, todayUploadBytes: 10, todayDownloadBytes: 10 } } }));
  expect(useWorkspace.getState().data).toBe(data);
  expect(screen.getAllByRole('row')[1]?.textContent).toContain('Edge');
  expect(screen.getByText('12 B / 16 B')).toBeDefined();
});

it('focuses confirmation for Delete, allows Escape, and deletes only the selected nodes on confirmation', async () => {
  await i18n.changeLanguage('zh-CN');
  const data = {
    store: {
      servers: [{ id: 'edge', name: 'Edge' }, { id: 'west', name: 'West' }, { id: 'other', name: 'Other' }],
      subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
    },
    desktopSettings: { visibleColumns: ['alias'], columnWidths: {} },
    appSettings: {},
  } as unknown as Bootstrap;
  const remove = vi.spyOn(desktop, 'deleteServers').mockResolvedValue({ ...data.store, servers: data.store.servers.slice(2) });
  function ShortcutsAndDialogs() {
    useKeyboardShortcuts();
    return <WorkspaceModals data={data} />;
  }
  renderTable(data, <ShortcutsAndDialogs />);
  fireEvent.click(screen.getByText('Edge'));
  fireEvent.click(screen.getByText('West'), { ctrlKey: true });
  const table = document.activeElement!;

  fireEvent.keyDown(table, { key: 'Delete' });
  expect(screen.getByRole('dialog').textContent).toContain('删除选中的 2 个节点？');
  const confirm = screen.getByRole('button', { name: '确认' });
  expect(document.activeElement).toBe(confirm);
  expect(remove).not.toHaveBeenCalled();

  fireEvent.keyDown(confirm, { key: 'Escape' });
  await waitFor(() => expect(document.activeElement).toBe(table));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(remove).not.toHaveBeenCalled();

  fireEvent.keyDown(table, { key: 'Delete' });
  fireEvent.click(screen.getByRole('button', { name: '确认' }));
  await waitFor(() => expect(document.activeElement).toBe(table));
  expect(remove).toHaveBeenCalledExactlyOnceWith(['edge', 'west']);
  expect(screen.queryByText('Edge')).toBeNull();
  expect(screen.queryByText('West')).toBeNull();
  expect(screen.getByText('Other')).toBeDefined();
});

it('replaces TCP and UDP results in the same cell as each test runs', async () => {
  await i18n.changeLanguage('zh-CN');
  const data = {
    store: {
      servers: [
        { id: 'edge', name: 'Edge', address: 'edge.example', protocol: 'VLESS', latencyMs: 42, udpLatencyMs: 78 } as ServerProfile,
        { id: 'other', name: 'Other', address: 'other.example', protocol: 'VLESS', udpLatencyMs: 90 } as ServerProfile,
      ],
      subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
    } satisfies ServerStore,
    desktopSettings: { visibleColumns: ['alias', 'udpLatency'], columnWidths: { latency: 80, udpLatency: 96 } },
    appSettings: { showNodeLatency: true },
  } as unknown as Bootstrap;
  renderTable(data);
  expect(screen.getByRole('columnheader', { name: '延迟' })).toBeDefined();
  expect(screen.queryByRole('columnheader', { name: 'UDP 延迟' })).toBeNull();
  const values = screen.getByTitle('TCP 42 ms').closest<HTMLElement>('[role="cell"]')!;
  expect(values.textContent).toBe('TCP 42 ms');
  expect(screen.getByTitle('UDP 90 ms').textContent).toBe('UDP 90 ms');

  const progress: TestProgress = {
    taskId: 'udp-test', operation: 'udp', kind: 'udp', completed: 0, total: 1, serverId: 'edge',
    latencyMs: null, speedMbps: null, exitIpInfo: null, outcome: 'running', done: false, cancelled: false,
  };
  act(() => useWorkspace.getState().updateTest([{ ...progress, targetIds: ['edge'] }]));
  expect(values.textContent).toBe('UDP 测试中…');

  act(() => useWorkspace.getState().updateTest([{ ...progress, completed: 1, outcome: 'failed', latencyMs: -1 }]));
  expect(values.textContent).toBe('UDP 超时');
  expect(useWorkspace.getState().data).toBe(data);
  act(() => useWorkspace.setState({ sort: 'LATENCY' }));
  expect(screen.getAllByRole('row')[1]?.textContent).toContain('Other');
  act(() => useWorkspace.getState().updateTest([{ ...progress, completed: 1, done: true }]));
  expect(useWorkspace.getState().data!.store.servers[0]).toMatchObject({ latencyMs: 42, udpLatencyMs: -1, lastLatencyKind: 'udp' });

  const tcp = { ...progress, taskId: 'tcp-test', operation: 'tcp' as const, kind: 'tcp' as const };
  act(() => useWorkspace.getState().updateTest([{ ...tcp, targetIds: ['edge'] }]));
  expect(values.textContent).toBe('TCP 测试中…');
  act(() => useWorkspace.getState().updateTest([{ ...tcp, done: true, cancelled: true }]));
  expect(values.textContent).toBe('UDP 超时');

  const retry = { ...tcp, taskId: 'tcp-retry' };
  act(() => useWorkspace.getState().updateTest([{ ...retry, targetIds: ['edge', 'other'] }]));
  act(() => useWorkspace.getState().updateTest([
    { ...retry, completed: 1, outcome: 'result', latencyMs: 56 },
    { ...retry, completed: 1, done: true, cancelled: true },
  ]));
  expect(values.textContent).toBe('TCP 56 ms');
  expect(useWorkspace.getState().data!.store.servers[0]).toMatchObject({ latencyMs: 56, udpLatencyMs: -1, lastLatencyKind: 'tcp' });
  expect(screen.getByTitle('UDP 90 ms')).toBeDefined();
});

it('shows the measured delay when saved settings previously hid node latency', async () => {
  await i18n.changeLanguage('zh-CN');
  const node = { id: 'edge', name: 'Edge', address: 'edge.example', protocol: 'VLESS', latencyMs: 42 } as ServerProfile;
  const data = {
    store: { servers: [node], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' },
    desktopSettings: { visibleColumns: ['alias', 'latency'], columnWidths: {} },
    appSettings: { showNodeLatency: false },
  } as unknown as Bootstrap;
  const saveSettings = vi.spyOn(desktop, 'saveSettings').mockImplementation(async appSettings => ({ ...data, appSettings }));
  const measure = vi.spyOn(desktop, 'delay').mockResolvedValue({
    ...data.store,
    servers: [{ ...node, latencyMs: 56, lastLatencyKind: 'tcp' }],
  });
  renderTable(data);
  expect(screen.queryByTitle('TCP 42 ms')).toBeNull();

  await act(() => runTest('delay', [node.id]));

  expect(saveSettings).toHaveBeenCalledExactlyOnceWith({ showNodeLatency: true });
  expect(measure).toHaveBeenCalledExactlyOnceWith([node.id]);
  expect(screen.getByTitle('TCP 56 ms').textContent).toBe('TCP 56 ms');
});

it('delegates row context menu from a single root and reorders nodes optimistically', async () => {
  await i18n.changeLanguage('zh-CN');
  const first = { id: 'first', name: 'First' } as ServerProfile;
  const second = { id: 'second', name: 'Second' } as ServerProfile;
  const data = {
    store: { servers: [first, second], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' },
    desktopSettings: { visibleColumns: ['alias'], columnWidths: {} },
    appSettings: {},
    runtimeStatus: { running: false, coreReady: true },
  } as unknown as Bootstrap;
  let resolveReorder!: (store: ServerStore) => void;
  const reorderSpy = vi.spyOn(desktop, 'reorderServers').mockImplementation(() => new Promise(resolve => {
    resolveReorder = resolve;
  }));
  function Shortcuts() {
    useKeyboardShortcuts();
    return null;
  }
  renderTable(data, <Shortcuts />);

  fireEvent.contextMenu(screen.getByText('Second'));
  expect(useWorkspace.getState().selected).toEqual(['second']);
  expect(await screen.findByRole('menuitem', { name: /编辑/ })).toBeDefined();
  fireEvent.keyDown(document.activeElement!, { key: 'Escape' });

  const area = document.querySelector<HTMLElement>('[data-profile-area]')!;
  area.focus();
  fireEvent.keyDown(area, { key: 'u' });
  // Optimistic reorder updates row order immediately before IPC resolves
  expect(useWorkspace.getState().data!.store.servers.map(node => node.id)).toEqual(['second', 'first']);
  expect(reorderSpy).toHaveBeenCalledExactlyOnceWith(['second', 'first']);
  await act(async () => {
    resolveReorder({ ...data.store, servers: [second, first] });
  });
  expect(useWorkspace.getState().data!.store.servers.map(node => node.id)).toEqual(['second', 'first']);
});

it('sorts by latency via workspace sort and column header without infinite re-renders', async () => {
  await i18n.changeLanguage('zh-CN');
  const data = {
    store: {
      servers: [
        { id: 'untested', name: 'Untested', address: 'a.example', protocol: 'VLESS' } as ServerProfile,
        { id: 'slow', name: 'Slow', address: 'b.example', protocol: 'VLESS', latencyMs: 240 } as ServerProfile,
        { id: 'fast', name: 'Fast', address: 'c.example', protocol: 'VLESS', latencyMs: 35 } as ServerProfile,
        { id: 'failed', name: 'Failed', address: 'd.example', protocol: 'VLESS', latencyMs: -1 } as ServerProfile,
      ],
      subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL',
    } satisfies ServerStore,
    desktopSettings: { visibleColumns: ['alias', 'latency'], columnWidths: {} },
    appSettings: { showNodeLatency: true },
    runtimeStatus: { running: false, coreReady: true },
  } as unknown as Bootstrap;
  renderTable(data);

  act(() => useWorkspace.setState({ sort: 'LATENCY' }));
  expect(screen.getAllByRole('row').slice(1).map(row => row.getAttribute('data-row-id'))).toEqual(['fast', 'slow', 'failed', 'untested']);

  act(() => useWorkspace.setState({ sort: 'NAME' }));
  expect(screen.getAllByRole('row').slice(1).map(row => row.getAttribute('data-row-id'))).toEqual(['failed', 'fast', 'slow', 'untested']);

  const latencyHeader = screen.getByRole('columnheader', { name: '延迟' });
  fireEvent.click(latencyHeader.querySelector('button')!);
  expect(useWorkspace.getState().sort).toBe('ORIGINAL');
  expect(latencyHeader.getAttribute('aria-sort')).toBe('ascending');
  expect(screen.getAllByRole('row').slice(1).map(row => row.getAttribute('data-row-id'))).toEqual(['fast', 'slow', 'failed', 'untested']);

  fireEvent.click(latencyHeader.querySelector('button')!);
  expect(latencyHeader.getAttribute('aria-sort')).toBe('descending');
  expect(screen.getAllByRole('row').slice(1).map(row => row.getAttribute('data-row-id'))).toEqual(['untested', 'failed', 'slow', 'fast']);
});
