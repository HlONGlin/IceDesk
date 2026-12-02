import { useEffect } from 'react';
import { desktop, isTauri, onEvent } from '../lib/tauri';
import { appendLogs, useWorkspace } from '../stores/workspace';
import { EventBatcher } from '../lib/eventBatcher';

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
    let trafficRequest = 0;
    let lastGroupSelection: { id: string | null } | undefined;
    let lastActivation: { id: string } | undefined;

    // 高频事件聚合器 - 防止过度重渲染
    // 60FPS 下，16ms 内的多个流量/连接事件会被合并成一个状态更新
    const batcher = new EventBatcher(16);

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
      if (useWorkspace.getState().data) refreshTraffic();
      else update();
    };

    document.addEventListener('visibilitychange', resume);

    // 注册高频事件处理器到聚合器
    // 策略：只保留最新的流量/连接数据，不需要所有中间状态
    batcher.on('traffic', (payloads) => {
      if (payloads.length > 0) {
        const traffic = payloads[payloads.length - 1] as any;
        useWorkspace.setState({ traffic });
      }
    });

    batcher.on('logs', (payloads) => {
      const allLogs = payloads.flat() as any[];
      if (allLogs.length > 0) {
        useWorkspace.setState(state => ({ logs: appendLogs(state.logs, allLogs) }));
      }
    });

    batcher.on('connections', (payloads) => {
      if (payloads.length > 0) {
        const connections = payloads[payloads.length - 1] as any;
        useWorkspace.setState({ connections });
      }
    });

    const listeners = [
      // 状态事件 - 立即处理（不聚合）
      onEvent('runtime://status', runtime =>
        useWorkspace.setState({ runtime, ...(runtime.running ? {} : { traffic: undefined, connections: undefined }) })
      ),
      // 高频流量数据 - 通过聚合器处理
      onEvent('runtime://traffic', traffic => batcher.add('traffic', traffic)),
      onEvent('traffic://totals-changed', refreshTraffic),
      // 日志数据 - 通过聚合器处理
      onEvent('monitor://log', entries => batcher.add('logs', entries)),
      // 连接数据 - 通过聚合器处理
      onEvent('monitor://connections', connections => batcher.add('connections', connections)),
      // 测速进度 - 立即处理（需要实时反馈）
      onEvent('test://progress', progress => {
        set.updateTest(progress);
        const test = progress.at(-1);
        if (test?.done && (test.cancelled || test.completed === test.total)) {
          set.toast({ level: 'info', title: test.cancelled ? 'testCancelled' : 'testFinished' });
        }
      }),
      // 订阅进度 - 立即处理
      onEvent('subscription://progress', subscription => useWorkspace.setState({ subscription })),
      // 数据变更 - 防抖处理
      onEvent('data://changed', update),
      // 服务器激活 - 立即处理
      onEvent('server://activated', runtime => {
        const id = runtime.activeServerId;
        if (id === null) return;
        lastActivation = { id };
        useWorkspace.setState(({ data }) => ({
          runtime,
          data: data && data.store.selectedId !== id ? { ...data, store: { ...data.store, selectedId: id } } : data,
        }));
      }),
      // 工作区变更 - 立即处理
      onEvent('workspace://changed', desk => {
        set.setDesktop(desk);
        refreshTraffic();
      }),
      // 分组选择 - 立即处理
      onEvent('group://selected', id => { lastGroupSelection = { id }; set.setGroup(id); }),
      // 导入、吐司等事件 - 立即处理
      onEvent('import://deeplink', imports),
      onEvent('app://toast', set.toast),
      onEvent('app://update', release => useWorkspace.setState({ release })),
      onEvent('tray://choose-node', () => document.querySelector<HTMLElement>('[data-profile-area]')?.focus()),
    ];

    void Promise.allSettled(listeners).then(() => { if (alive) imports(); });

    return () => {
      alive = false;
      clearTimeout(refresh);
      batcher.clear();
      document.removeEventListener('visibilitychange', resume);
      listeners.forEach(listener => { void listener.then(off => off()).catch(() => {}); });
    };
  }, []);
}
