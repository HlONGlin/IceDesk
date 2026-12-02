import { useEffect } from 'react';
import { desktop, isTauri, onEvent } from '../lib/tauri';
import { appendLogs, useWorkspace } from '../stores/workspace';

function showsTrafficTotals(columns?: string[]) {
  return columns?.includes('today') || columns?.includes('total');
}

export function useTauriEvents() {
  useEffect(() => {
    if (!isTauri()) return;
    const set = useWorkspace.getState();
    let alive = true;
    let refresh: ReturnType<typeof setTimeout> | undefined;
    let refreshId = 0;
    let lastGroupSelection: { id: string | null } | undefined;
    const update = () => {
      const request = ++refreshId;
      clearTimeout(refresh);
      refresh = setTimeout(() => {
        const groupAtStart = lastGroupSelection;
        const runtimeAtRequest = useWorkspace.getState().runtime ?? null;
        void desktop.bootstrap().then(data => {
          if (!alive || request !== refreshId) return;
          if (lastGroupSelection && lastGroupSelection !== groupAtStart) data.store.selectedGroupId = lastGroupSelection.id;
          set.setData(data, runtimeAtRequest);
        }).catch(() => {});
      }, 100);
    };
    const imports = () => { void desktop.drainDeepLinks().then(items => { if (alive) items.forEach(set.addImport); }).catch(() => {}); };
    const resume = () => { if (!document.hidden) { imports(); update(); } };
    document.addEventListener('visibilitychange', resume);
    const listeners = [
      onEvent('runtime://status', runtime => useWorkspace.setState({ runtime, ...(runtime.running ? {} : { traffic: undefined, connections: undefined }) })),
      onEvent('runtime://traffic', traffic => useWorkspace.setState({ traffic })),
      onEvent('traffic://totals-changed', () => {
        if (!document.hidden && showsTrafficTotals(useWorkspace.getState().data?.desktopSettings.visibleColumns)) update();
      }),
      onEvent('monitor://log', entries => useWorkspace.setState(state => ({ logs: appendLogs(state.logs, entries) }))),
      onEvent('monitor://connections', connections => useWorkspace.setState({ connections })),
      onEvent('test://progress', progress => {
        set.updateTest(progress);
        const test = progress.at(-1);
        if (test?.done && (test.cancelled || test.completed === test.total)) set.toast({ level: 'info', title: test.cancelled ? 'testCancelled' : 'testFinished' });
      }),
      onEvent('subscription://progress', subscription => useWorkspace.setState({ subscription })),
      onEvent('data://changed', update),
      onEvent('workspace://changed', desk => {
        set.setDesktop(desk);
        if (showsTrafficTotals(desk.visibleColumns)) update();
      }),
      onEvent('group://selected', id => { lastGroupSelection = { id }; set.setGroup(id); }),
      onEvent('import://deeplink', imports), onEvent('app://toast', set.toast), onEvent('app://update', release => useWorkspace.setState({ release })),
      onEvent('tray://choose-node', () => document.querySelector<HTMLElement>('[data-profile-area]')?.focus()),
    ];
    void Promise.allSettled(listeners).then(() => { if (alive) imports(); });
    return () => { alive = false; clearTimeout(refresh); document.removeEventListener('visibilitychange', resume); listeners.forEach(listener => { void listener.then(off => off()).catch(() => {}); }); };
  }, []);
}
