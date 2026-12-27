import { useEffect } from 'react';
import { desktop, isTauri, onEvent } from '../lib/tauri';
import { appendLogs, useWorkspace } from '../stores/workspace';
import { EventBatcher } from '../lib/eventBatcher';
import type { Connections, LogEntry, TestProgress, Traffic } from '../types/ipc';

function showsTrafficTotals(columns?: string[]) {
  return columns?.includes('today') || columns?.includes('total');
}

function sameTraffic(a?: Traffic, b?: Traffic) {
  return Boolean(
    a && b
    && a.proxyUp === b.proxyUp
    && a.proxyDown === b.proxyDown
    && a.directUp === b.directUp
    && a.directDown === b.directDown
    && a.sessionUp === b.sessionUp
    && a.sessionDown === b.sessionDown,
  );
}

export function useTauriEvents() {
  useEffect(() => {
    if (!isTauri()) return;
    const set = useWorkspace.getState();
    let alive = true;
    let refresh: ReturnType<typeof setTimeout> | undefined;
    let refreshId = 0;
    let trafficRequest = 0;
    let lastGroupSelection: { id: string | null } | undefined;
    let lastActivation: { id: string } | undefined;

    // 高频事件聚合器：60fps 对齐帧间隔合并流更新并过滤空闲重复帧
    const batcher = new EventBatcher(16);
    const logBatcher = new EventBatcher(64);
    const testBatcher = new EventBatcher(16);

    const update = () => {
      const request = ++refreshId;
      clearTimeout(refresh);
      refresh = setTimeout(() => {
        const groupAtStart = lastGroupSelection;
        const activationAtStart = lastActivation;
        const runtimeAtRequest = useWorkspace.getState().runtime ?? null;
        void desktop.bootstrap().then(data => {
          if (!alive || request !== refreshId) return;
          if (lastGroupSelection && lastGroupSelection !== groupAtStart) data.store.selectedGroupId = lastGroupSelection.id;
          const activated = lastActivation;
          if (activated && activated !== activationAtStart && data.store.servers.some(node => node.id === activated.id)) {
            data.store.selectedId = activated.id;
          }
          set.setData(data, runtimeAtRequest);
        }).catch(() => {});
      }, 100);
    };

    const refreshTraffic = () => {
      const data = useWorkspace.getState().data;
      if (document.hidden || !showsTrafficTotals(data?.desktopSettings.visibleColumns)) return;
      const request = ++trafficRequest;
      const servers = data?.store.servers;
      void desktop.trafficTotals().then(trafficTotals => {
        if (alive && request === trafficRequest && useWorkspace.getState().data?.store.servers === servers) {
          useWorkspace.setState({ trafficTotals });
        }
      }).catch(() => {});
    };

    const imports = () => { void desktop.drainDeepLinks().then(items => { if (alive) items.forEach(set.addImport); }).catch(() => {}); };
    const resume = () => {
      if (document.hidden) return;
      imports();
      if (useWorkspace.getState().data) {
        refreshTraffic();
        reconcile();
      } else update();
    };

    document.addEventListener('visibilitychange', resume);

    batcher.on('traffic', (payloads) => {
      if (document.hidden || payloads.length === 0) return;
      const traffic = payloads[payloads.length - 1] as Traffic;
      const current = useWorkspace.getState();
      if (current.data?.appSettings.showTrafficStats === false || sameTraffic(current.traffic, traffic)) return;
      useWorkspace.setState({ traffic });
    });

    logBatcher.on('logs', (payloads) => {
      if (document.hidden) return;
      const allLogs = payloads.flat() as LogEntry[];
      if (allLogs.length > 0) {
        useWorkspace.setState(state => ({ logs: appendLogs(state.logs, allLogs) }));
      }
    });

    testBatcher.on('test', (payloads) => {
      const merged = payloads.flat() as TestProgress[];
      if (merged.length === 0) return;
      set.updateTest(merged);
      const test = merged.at(-1);
      if (test?.done && (test.cancelled || test.completed === test.total)) {
        set.toast({ level: 'info', title: test.cancelled ? 'testCancelled' : 'testFinished' });
      }
    });

    batcher.on('connections', (payloads) => {
      if (document.hidden || payloads.length === 0) return;
      const connections = payloads[payloads.length - 1] as Connections;
      useWorkspace.setState({ connections });
    });

    const applyRuntime = (runtime: NonNullable<typeof set.runtime>) => {
      if (alive) useWorkspace.setState({ runtime, ...(runtime.running ? {} : { traffic: undefined, connections: undefined }) });
    };
    const statusListener = onEvent('runtime://status', applyRuntime);
    // Wait for initial data and the listener. On resume, bypass any bootstrap
    // started before suspension and ignore replies overtaken by events or another resume.
    let unsubscribe: (() => void) | undefined;
    let reconciliationId = 0;
    const reconcile = () => {
      const { data, runtime } = useWorkspace.getState();
      if (!data) return;
      unsubscribe?.();
      unsubscribe = undefined;
      const id = ++reconciliationId;
      void desktop.bootstrap(true).then(snapshot => {
        if (id === reconciliationId && useWorkspace.getState().runtime === runtime) applyRuntime(snapshot.runtimeStatus);
      }).catch(() => {});
    };
    void statusListener.then(() => {
      if (!alive) return;
      if (useWorkspace.getState().data) reconcile();
      else unsubscribe = useWorkspace.subscribe(reconcile);
    }).catch(() => {});

    const listeners = [
      statusListener,
      onEvent('runtime://traffic', traffic => batcher.add('traffic', traffic)),
      onEvent('traffic://totals-changed', refreshTraffic),
      onEvent('monitor://log', entries => logBatcher.add('logs', entries)),
      onEvent('monitor://connections', connections => batcher.add('connections', connections)),
      onEvent('test://progress', progress => {
        testBatcher.add('test', progress);
        if (progress.at(-1)?.done) testBatcher.flush();
      }),
      onEvent('subscription://progress', subscription => useWorkspace.setState({ subscription })),
      onEvent('data://changed', update),
      onEvent('server://activated', runtime => {
        const id = runtime.activeServerId;
        if (id === null) return;
        lastActivation = { id };
        useWorkspace.setState(({ data, activatingId }) => ({
          runtime,
          activatingId: activatingId === id ? undefined : activatingId,
          data: data && data.store.selectedId !== id ? { ...data, store: { ...data.store, selectedId: id } } : data,
        }));
      }),
      onEvent('workspace://changed', desk => {
        set.setDesktop(desk);
        refreshTraffic();
      }),
      onEvent('group://selected', id => { lastGroupSelection = { id }; set.setGroup(id); }),
      onEvent('import://deeplink', imports),
      onEvent('app://toast', set.toast),
      onEvent('app://update', release => useWorkspace.setState({ release })),
      onEvent('update://progress', updateProgress => useWorkspace.setState({ updateProgress })),
      onEvent('tray://choose-node', () => document.querySelector<HTMLElement>('[data-profile-area]')?.focus()),
    ];

    void Promise.allSettled(listeners).then(() => { if (alive) imports(); });

    return () => {
      alive = false;
      unsubscribe?.();
      clearTimeout(refresh);
      batcher.clear();
      logBatcher.clear();
      testBatcher.clear();
      document.removeEventListener('visibilitychange', resume);
      listeners.forEach(listener => { void listener.then(off => off()).catch(() => {}); });
    };
  }, []);
}
