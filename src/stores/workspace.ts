import { create } from 'zustand';
import type { Bootstrap, Connections, ImportPreview, LogEntry, NodeTraffic, Release, RuntimeStatus, Snapshot, SubscriptionProgress, TestKind, TestProgress, Toast, Traffic, UpdateProgress } from '../types/ipc';
import type { DesktopSettings, GroupSort, Protocol, ServerProfile, ServerStore } from '../types/models';

export type ModalName = 'options' | 'routing' | 'appLock' | 'dns' | 'groups' | 'node' | 'import' | 'share' | 'backup' | 'hotkeys' | 'uwp' | 'about' | 'paste' | 'move' | 'confirm';
export interface Modal { name: ModalName; id?: string; ids?: string[]; protocol?: Protocol; mode?: 'chain' | 'balance' | 'custom'; tab?: string; text?: string; confirm?: () => Promise<unknown>; focusConfirm?: boolean }
export type PendingImport = ImportPreview & { defaultTargetGroupId?: string };
export type InspectorTab = 'logs' | 'proxies' | 'connections';
export type TestColumn = 'latency' | 'udpLatency' | 'speed' | 'exitIp';
export interface TestCell { outcome: 'running' | 'failed' | 'skipped'; speedMbps?: number | null }
export type TestRow = Partial<Record<TestColumn, TestCell>>;
type TestMeasurement = Partial<Pick<ServerProfile, 'latencyMs' | 'udpLatencyMs' | 'lastLatencyKind' | 'speedMbps' | 'exitIpInfo'>>;

export function withTestMeasurements<T extends Pick<ServerStore, 'servers'>>(store: T, measurements?: ReadonlyMap<string, TestMeasurement>): T {
  if (!measurements?.size) return store;
  return { ...store, servers: store.servers.map(node => {
    const result = measurements.get(node.id);
    return result ? { ...node, ...result } : node;
  }) };
}

export interface ActiveTestTask {
  operation: TestKind;
  completed: number;
  total: number;
  targetIds: string[];
  columns: TestColumn[];
}

interface Workspace {
  data?: Bootstrap;
  runtime?: RuntimeStatus;
  traffic?: Traffic;
  trafficTotals?: NodeTraffic;
  logs: LogEntry[];
  connections?: Connections;
  test?: TestProgress;
  activeTests: Record<string, ActiveTestTask>;
  testBusy: boolean;
  testCancelling: boolean;
  testCells: Record<string, TestRow>;
  testMeasurements: ReadonlyMap<string, TestMeasurement>;
  updateTest: (progress: TestProgress[]) => void;
  subscription?: SubscriptionProgress;
  updateProgress?: UpdateProgress;
  coreOperation?: 'reload' | 'tun';
  release?: Release;
  group: string;
  search: string;
  sort: GroupSort;
  selected: string[];
  anchor?: string;
  startupNode?: string;
  activatingId?: string;
  tab: InspectorTab;
  modal?: Modal;
  imports: PendingImport[];
  toasts: (Toast & { id: number })[];
  busy: number;
  setData: (data: Bootstrap, runtimeAtRequest?: RuntimeStatus | null) => void;
  setStore: (store: ServerStore) => void;
  setGroup: (id: string | null) => void;
  setSnapshot: (snapshot: Snapshot) => void;
  setDesktop: (desktopSettings: DesktopSettings) => void;
  open: (modal?: Modal) => void;
  addImport: (preview: PendingImport) => void;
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
  activeTests: {}, testBusy: false, testCancelling: false, testCells: {}, testMeasurements: new Map(),
  updateTest: progress => set(state => {
    const last = progress.at(-1);
    if (!last) return state;
    const activeTests: Record<string, ActiveTestTask> = { ...state.activeTests };
    const testCells = { ...state.testCells };
    const measurements = new Map(state.testMeasurements);
    let anyDone = false;
    for (const item of progress) {
      if (item.targetIds) {
        // Adopt any matching optimistic placeholder for the same operation.
        for (const [key, entry] of Object.entries(activeTests)) {
          if (key.startsWith('optimistic:') && entry.operation === item.operation) {
            delete activeTests[key];
            break;
          }
        }
        const columns: TestColumn[] = item.operation === 'udp' ? ['udpLatency'] : item.operation === 'exitIp' ? ['exitIp'] : ['latency'];
        if (item.operation === 'download' || item.operation === 'combined') columns.push('speed');
        if (item.operation !== 'tcp' && columns.includes('latency') && state.data?.desktopSettings.visibleColumns.includes('exitIp') && state.data.desktopSettings.ipLookupUrl.trim()) columns.push('exitIp');
        activeTests[item.taskId] = {
          operation: item.operation,
          completed: 0,
          total: item.total,
          targetIds: item.targetIds,
          columns,
        };
        for (const id of item.targetIds) {
          const cells = { ...testCells[id] };
          for (const column of columns) cells[column] = { outcome: 'running' };
          testCells[id] = cells;
        }
        continue;
      }
      if (item.done) {
        anyDone = true;
        const finished = activeTests[item.taskId];
        delete activeTests[item.taskId];
        // Collect columns still actively running in other concurrent tasks.
        const stillRunning = new Map<string, Set<TestColumn>>();
        for (const task of Object.values(activeTests)) {
          for (const id of task.targetIds) {
            let set = stillRunning.get(id);
            if (!set) { set = new Set(); stillRunning.set(id, set); }
            for (const col of task.columns) set.add(col);
          }
        }
        const clearIds = finished ? finished.targetIds : Object.keys(testCells);
        for (const id of clearIds) {
          const row = testCells[id];
          if (!row) continue;
          const keepCols = stillRunning.get(id);
          const cells = Object.fromEntries(
            Object.entries(row).filter(([col, value]) => value.outcome !== 'running' || Boolean(keepCols?.has(col as TestColumn))),
          );
          if (Object.keys(cells).length) testCells[id] = cells;
          else delete testCells[id];
        }
        continue;
      }
      const existing = activeTests[item.taskId];
      if (existing && item.completed > existing.completed) {
        activeTests[item.taskId] = { ...existing, completed: item.completed, total: item.total };
      }
      if (!state.data || !item.serverId) continue;
      const column = item.kind === 'udp' ? 'udpLatency' : item.kind === 'download' ? 'speed' : item.kind === 'exitIp' ? 'exitIp' : 'latency';
      const row = { ...testCells[item.serverId] };
      if (item.outcome === 'result' || ((column === 'latency' || column === 'udpLatency') && item.outcome === 'failed')) delete row[column];
      else row[column] = { outcome: item.outcome, speedMbps: item.speedMbps };
      if (Object.keys(row).length) testCells[item.serverId] = row;
      else delete testCells[item.serverId];
      if (item.outcome === 'running') continue;

      const measurement = { ...measurements.get(item.serverId) };
      switch (column) {
        case 'latency': measurement.latencyMs = item.latencyMs; measurement.lastLatencyKind = 'tcp'; break;
        case 'udpLatency': measurement.udpLatencyMs = item.latencyMs; measurement.lastLatencyKind = 'udp'; break;
        case 'speed': measurement.speedMbps = item.speedMbps; break;
        case 'exitIp': measurement.exitIpInfo = item.exitIpInfo; break;
      }
      measurements.set(item.serverId, measurement);
    }
    const remaining = Object.values(activeTests);
    const hasActive = remaining.length > 0;
    const summaryTest: TestProgress = hasActive
      ? {
          ...last,
          done: false,
          cancelled: false,
          operation: remaining[remaining.length - 1]!.operation,
          completed: remaining.reduce((sum, task) => sum + task.completed, 0),
          total: remaining.reduce((sum, task) => sum + task.total, 0),
        }
      : last;
    if (!anyDone) return { test: summaryTest, activeTests, testCells, testMeasurements: measurements };
    const next = {
      test: summaryTest,
      activeTests,
      testCells,
      testMeasurements: hasActive ? measurements : new Map<string, TestMeasurement>(),
      testCancelling: hasActive ? state.testCancelling : false,
    };
    if (!state.data || !measurements.size) return next;
    return { ...next, data: { ...state.data, store: withTestMeasurements(state.data.store, measurements) } };
  }),
  setData: (data, runtimeAtRequest) => set(current => ({
    data,
    activatingId: undefined,
    trafficTotals: undefined,
    runtime: runtimeAtRequest !== undefined && current.runtime !== (runtimeAtRequest ?? undefined)
      ? current.runtime ?? data.runtimeStatus
      : data.runtimeStatus,
    ...(!current.data && data.recentLogs?.length ? { logs: appendLogs(current.logs, data.recentLogs) } : {}),
    ...(!current.data && data.release ? { release: data.release } : {}),
    ...groupSelection(data.store, current),
    ...(!current.data && { startupNode: data.store.selectedId ?? undefined }),
  })),
  setGroup: selectedGroupId => set(current => {
    if (!current.data || current.data.store.selectedGroupId === selectedGroupId) return current;
    const store = { ...current.data.store, selectedGroupId };
    return { data: { ...current.data, store }, ...groupSelection(store, current), startupNode: undefined };
  }),
  setStore: store => set(current => {
    const group = groupSelection(store, current);
    if (group.group !== undefined || !current.selected.length) {
      return { data: current.data && { ...current.data, store }, trafficTotals: undefined, ...group };
    }
    const ids = new Set(store.servers.map(node => node.id));
    return { data: current.data && { ...current.data, store }, trafficTotals: undefined, selected: current.selected.filter(id => ids.has(id)) };
  }),
  setSnapshot: snapshot => set(current => ({ data: current.data && { ...current.data, ...snapshot }, trafficTotals: undefined, ...groupSelection(snapshot.store, current) })),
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

/**
 * 优化版日志追加 - 使用更高效的数组操作
 * 相比之前的 concat().slice()，减少临时数组创建和内存复制
 *
 * 注意：当需要更多精细控制时，可以升级为环形缓冲区
 */
export function appendLogs(buffer: LogEntry[], logs: LogEntry[]): LogEntry[] {
  if (logs.length === 0) return buffer;
  if (logs.length >= 2000) return logs.slice(logs.length - 2000);
  const keep = 2000 - logs.length;
  return buffer.length > keep ? buffer.slice(buffer.length - keep).concat(logs) : buffer.concat(logs);
}

export async function attempt<T>(operation: () => Promise<T>, track = true): Promise<T | undefined> {
  if (track) useWorkspace.setState(state => ({ busy: state.busy + 1 }));
  try { return await operation(); }
  catch (error) {
    const detail = typeof error === 'string'
      ? error
      : error instanceof Error
        ? error.message
        : error && typeof error === 'object' && 'message' in error && typeof error.message === 'string'
          ? error.message
          : undefined;
    useWorkspace.getState().toast({ level: 'error', title: 'failed', detail });
    return undefined;
  } finally { if (track) useWorkspace.setState(state => ({ busy: Math.max(0, state.busy - 1) })); }
}
