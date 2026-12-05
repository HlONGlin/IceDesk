import type { TFunction } from 'i18next';
import { desktop } from '../../lib/tauri';
import { changeAppearance, changeStore, changeWorkspace, exportYaml, shareLinks } from '../../lib/workspaceActions';
import { reorder, visibleProfileColumns, visibleProfiles } from '../../lib/profiles';
import { attempt, useWorkspace, withTestMeasurements } from '../../stores/workspace';
import type { TestKind } from '../../types/ipc';
import type { MenuAction } from '../ui';

export const testLabels: Record<TestKind, string> = { tcp: 'tcp', delay: 'realDelay', udp: 'udpTest', download: 'downloadTest', combined: 'combinedTest', exitIp: 'ipLookup' };

export async function runTest(type: TestKind, ids: string[]) {
  const state = useWorkspace.getState();
  const first = ids[0];
  if (!first || state.testBusy || (state.test && !state.test.done)) return;
  useWorkspace.setState({ testBusy: true });
  const actions = { tcp: desktop.tcping, delay: desktop.delay, udp: desktop.udp, download: desktop.speed, combined: desktop.combined };
  try {
    await changeStore(async () => {
      const visible = visibleProfileColumns(useWorkspace.getState().data?.desktopSettings.visibleColumns);
      const columns = type === 'exitIp' ? ['exitIp'] : type === 'download' || type === 'combined' ? ['latency', 'speed'] : ['latency'];
      const missing = columns.filter(column => !visible.includes(column));
      if (missing.length) await changeWorkspace({ visibleColumns: [...visible, ...missing] });
      if (columns.includes('latency') && useWorkspace.getState().data?.appSettings.showNodeLatency === false) {
        await changeAppearance({ showNodeLatency: true });
      }
      return type === 'exitIp' ? desktop.exitIp(first) : actions[type](ids);
    });
  } finally {
    useWorkspace.setState({ testBusy: false, testCancelling: false });
  }
}

export async function cancelTest() {
  const state = useWorkspace.getState();
  if (!state.test || state.test.done || state.testCancelling) return;
  useWorkspace.setState({ testCancelling: true });
  await attempt(desktop.cancelTests, false);
}

let activating = false;
let queuedActivationId: string | undefined;

export async function activateProfile(id?: string) {
  if (!id || !useWorkspace.getState().runtime?.coreReady) return;
  useWorkspace.setState({ activatingId: id });
  if (activating) {
    queuedActivationId = id;
    return;
  }
  activating = true;
  let target: string | undefined = id;
  try {
    while (target) {
      const current: string = target;
      queuedActivationId = undefined;
      useWorkspace.setState({ activatingId: current });
      await attempt(() => desktop.activate(current));
      target = queuedActivationId && queuedActivationId !== current ? queuedActivationId : undefined;
    }
  } finally {
    activating = false;
    queuedActivationId = undefined;
    useWorkspace.setState({ activatingId: undefined });
  }
}

export function testActions(t: TFunction, selected: string[], all: string[]): MenuAction[] {
  const state = useWorkspace.getState();
  const busy = state.testBusy || Boolean(state.test && !state.test.done);
  const entries: [TestKind, string?, string?][] = [
    ['tcp', 'Ctrl+O'], ['delay', 'Ctrl+R'], ['udp'], ['download', 'Ctrl+T'],
    ['combined', 'Ctrl+E', 'testAllCombined'], ['exitIp'],
  ];
  return entries.map(([kind, shortcut, label]) => {
    const ids = kind === 'combined' ? all : selected;
    return {
      label: t(label ?? testLabels[kind]), shortcut,
      disabled: busy || !ids.length || (kind !== 'tcp' && !state.runtime?.coreReady),
      run: () => void runTest(kind, ids),
    };
  });
}

function applyOptimisticReorder(orderedIds: string[]) {
  const current = useWorkspace.getState().data;
  if (!current) return undefined;
  const previous = current.store;
  const order = new Map(orderedIds.map((id, index) => [id, index]));
  const matching = previous.servers.filter(node => order.has(node.id));
  matching.sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
  let cursor = 0;
  const servers = previous.servers.map(node => order.has(node.id) ? (matching[cursor++] ?? node) : node);
  useWorkspace.getState().setStore({ ...previous, servers });
  return previous;
}
export function profileActions(t: TFunction, ids: string[], visibleIds?: string[]): MenuAction[] {
  const state = useWorkspace.getState();
  const disabled = ids.length === 0;
  const id = ids[0];
  const selectedGroup = state.data?.store;
  const scopeIds = visibleIds ?? (selectedGroup ? visibleProfiles(withTestMeasurements(selectedGroup, state.sort === 'LATENCY' ? state.testMeasurements : undefined), state.group, state.search, state.sort).map(node => node.id) : []);
  const inView = () => scopeIds;
  const run = (callback: () => Promise<unknown>) => () => { void attempt(callback); };
  const sort = (direction: 'top' | 'up' | 'down' | 'bottom') => () => {
    const nextOrder = reorder(inView(), ids, direction);
    const previous = applyOptimisticReorder(nextOrder);
    if (useWorkspace.getState().sort !== 'ORIGINAL') useWorkspace.setState({ sort: 'ORIGINAL' });
    void attempt(async () => {
      try { useWorkspace.getState().setStore(await desktop.reorderServers(nextOrder)); }
      catch (error) { if (previous) useWorkspace.getState().setStore(previous); throw error; }
    }, false);
  };
  const action = (label: string, run: MenuAction['run'], shortcut?: string, blocked = disabled): MenuAction => ({ label: t(label), run, shortcut, disabled: blocked });
  const removeFailed = () => {
    const scope = new Set(ids.length ? ids : inView());
    const failed = selectedGroup?.servers.filter(node => scope.has(node.id) && !node.composition && node.customRawYaml == null && (node.latencyMs ?? 0) < 0).map(node => node.id) ?? [];
    if (!failed.length) { state.toast({ level: 'info', title: 'noFailedTests' }); return; }
    state.open({ name: 'confirm', text: t('confirmDelete', { count: failed.length }), confirm: async () => state.setStore(await desktop.removeInvalid(failed)) });
  };
  return [
    action('activate', () => void activateProfile(id), 'Enter', !id || !state.runtime?.coreReady),
    action('edit', () => state.open({ name: 'node', id }), 'Ctrl+D'),
    action('clone', () => void changeStore(() => desktop.cloneServers(ids))),
    action('delete', () => state.open({
      name: 'confirm',
      text: t('confirmDelete', { count: ids.length }),
      confirm: async () => state.setStore(await desktop.deleteServers(ids)),
      focusConfirm: true,
    }), 'Del'),
    { label: '', divider: true },
    ...testActions(t, ids, inView()),
    { label: t('sort'), children: [action('top', sort('top'), 'T'), action('up', sort('up'), 'U'), action('down', sort('down'), 'D'), action('bottom', sort('bottom'), 'B'),
      action('sortByTest', () => useWorkspace.setState({ sort: 'LATENCY' }), undefined, false)] },
    action('selectAll', () => useWorkspace.setState({ selected: inView() }), 'Ctrl+A', false),
    action('move', () => state.open({ name: 'move', ids })), action('dedupe', () => void changeStore(() => desktop.deduplicate(ids.length ? ids : inView())), undefined, false),
    action('invalidNodes', removeFailed, undefined, state.testBusy), { label: '', divider: true },
    { label: t('share'), disabled, children: [action('share', () => state.open({ name: 'share', ids }), 'Ctrl+F'), action('copyLink', run(() => shareLinks(ids, false)), 'Ctrl+C'), action('copyBase64', run(() => shareLinks(ids, true))), action('exportYaml', run(() => id ? exportYaml(id, false) : Promise.resolve())), action('copyYaml', run(() => id ? exportYaml(id, true) : Promise.resolve()))] },
    action('chain', () => state.open({ name: 'node', mode: 'chain', ids }), undefined, ids.length < 2),
    action('balance', () => state.open({ name: 'node', mode: 'balance', ids }), undefined, ids.length < 2),
  ];
}
