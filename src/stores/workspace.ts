import { create } from 'zustand';
import type { Bootstrap, Connections, ImportPreview, LogEntry, Release, RuntimeStatus, Snapshot, SubscriptionProgress, TestProgress, Toast, Traffic } from '../types/ipc';
import type { DesktopSettings, GroupSort, Protocol, ServerStore } from '../types/models';

export type ModalName = 'options' | 'routing' | 'dns' | 'groups' | 'node' | 'import' | 'share' | 'backup' | 'hotkeys' | 'uwp' | 'about' | 'paste' | 'move' | 'confirm';
export interface Modal { name: ModalName; id?: string; ids?: string[]; protocol?: Protocol; mode?: 'chain' | 'balance' | 'custom'; tab?: string; text?: string; confirm?: () => Promise<unknown> }
export type InspectorTab = 'logs' | 'proxies' | 'connections';
export type TestColumn = 'latency' | 'udpLatency' | 'speed' | 'exitIp';
export interface TestCell { outcome: 'running' | 'failed' | 'skipped'; speedMbps?: number | null }
type TestRow = Partial<Record<TestColumn, TestCell>>;

interface Workspace {
  data?: Bootstrap;
  runtime?: RuntimeStatus;
  traffic?: Traffic;
  logs: LogEntry[];
  connections?: Connections;
  test?: TestProgress;
  testBusy: boolean;
  testCancelling: boolean;
  testCells: Record<string, TestRow>;
  updateTest: (progress: TestProgress) => void;
  subscription?: SubscriptionProgress;
  coreOperation?: 'reload' | 'tun';
  release?: Release;
  group: string;
  search: string;
  sort: GroupSort;
  selected: string[];
  anchor?: string;
  tab: InspectorTab;
  modal?: Modal;
  imports: ImportPreview[];
  toasts: (Toast & { id: number })[];
  busy: number;
  setData: (data: Bootstrap) => void;
  setStore: (store: ServerStore) => void;
  setSnapshot: (snapshot: Snapshot) => void;
  setDesktop: (desktopSettings: DesktopSettings) => void;
  open: (modal?: Modal) => void;
  addImport: (preview: ImportPreview) => void;
  dismissImport: () => void;
  toast: (value: Toast) => void;
}

let nextToast = 0;
function groupSelection(store: ServerStore, current: Workspace) {
  const id = store.selectedGroupId;
  const entry = id ? store.localGroups.find(group => group.id === id) ?? store.subscriptions.find(group => group.id === id) : undefined;
  const group = entry?.id ?? '';
  return group === current.group ? {} : { group, selected: [], anchor: undefined, sort: entry?.sort ?? 'ORIGINAL' as const };
}

export const useWorkspace = create<Workspace>((set) => ({
  logs: [], group: '', search: '', sort: 'ORIGINAL', selected: [], tab: 'logs', imports: [], toasts: [], busy: 0,
  testBusy: false, testCancelling: false, testCells: {},
  updateTest: test => set(state => {
    const testCells = { ...state.testCells };
    if (test.targetIds) {
      const columns: TestColumn[] = test.operation === 'udp' ? ['udpLatency'] : test.operation === 'exitIp' ? ['exitIp'] : ['latency'];
      if (test.operation === 'download' || test.operation === 'combined') columns.push('speed');
      if (test.operation !== 'tcp' && columns.includes('latency') && state.data?.desktopSettings.visibleColumns.includes('exitIp') && state.data.desktopSettings.ipLookupUrl.trim()) columns.push('exitIp');
      for (const id of test.targetIds) {
        const cells = { ...testCells[id] };
        for (const column of columns) cells[column] = { outcome: 'running' };
        testCells[id] = cells;
      }
      return { test, testCells };
    }
    if (test.done) {
      for (const [id, row] of Object.entries(testCells)) {
        const cells = Object.fromEntries(Object.entries(row).filter(([, value]) => value.outcome !== 'running'));
        if (Object.keys(cells).length) testCells[id] = cells;
        else delete testCells[id];
      }
      return { test, testCells, testCancelling: false };
    }
    if (!state.data || !test.serverId) return { test };
    const column = test.kind === 'udp' ? 'udpLatency' : test.kind === 'download' ? 'speed' : test.kind === 'exitIp' ? 'exitIp' : 'latency';
    const row = { ...testCells[test.serverId] };
    if (test.outcome === 'result' || (column === 'latency' || column === 'udpLatency') && test.outcome === 'failed') delete row[column];
    else row[column] = { outcome: test.outcome, speedMbps: test.speedMbps };
    if (Object.keys(row).length) testCells[test.serverId] = row;
    else delete testCells[test.serverId];
    if (test.outcome === 'running') return { test, testCells };
    const measurement = {
      latency: { latencyMs: test.latencyMs, lastLatencyKind: 'tcp' as const },
      udpLatency: { udpLatencyMs: test.latencyMs, lastLatencyKind: 'udp' as const },
      speed: { speedMbps: test.speedMbps },
      exitIp: { exitIpInfo: test.exitIpInfo },
    }[column];
    const { store } = state.data;
    return { test, testCells, data: { ...state.data, store: { ...store, servers: store.servers.map(node => node.id === test.serverId ? { ...node, ...measurement } : node) } } };
  }),
  setData: data => set(current => ({ data, runtime: data.runtimeStatus, ...groupSelection(data.store, current) })),
  setStore: store => set(current => ({ data: current.data && { ...current.data, store }, selected: current.selected.filter(id => store.servers.some(node => node.id === id)), ...groupSelection(store, current) })),
  setSnapshot: snapshot => set(current => ({ data: current.data && { ...current.data, ...snapshot }, ...groupSelection(snapshot.store, current) })),
  setDesktop: desktopSettings => set(({ data }) => ({ data: data && { ...data, desktopSettings } })),
  open: modal => set({ modal }),
  addImport: preview => set(state => ({ imports: state.imports.some(item => item.token === preview.token) ? state.imports : [...state.imports, preview] })),
  dismissImport: () => set(state => ({ imports: state.imports.slice(1) })),
  toast: value => {
    const id = nextToast++;
    set(state => ({ toasts: [...state.toasts.slice(-3), { ...value, id }] }));
    setTimeout(() => set(state => ({ toasts: state.toasts.filter(item => item.id !== id) })), 6500);
  },
}));

export function appendLogs(buffer: LogEntry[], logs: LogEntry[]) { return buffer.concat(logs).slice(-2000); }

export async function attempt<T>(operation: () => Promise<T>, track = true): Promise<T | undefined> {
  if (track) useWorkspace.setState(state => ({ busy: state.busy + 1 }));
  try { return await operation(); }
  catch (error) {
    const detail = typeof error === 'string' ? error : undefined;
    useWorkspace.getState().toast({ level: 'error', title: 'failed', detail });
    return undefined;
  } finally { if (track) useWorkspace.setState(state => ({ busy: Math.max(0, state.busy - 1) })); }
}
