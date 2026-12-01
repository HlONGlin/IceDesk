// @vitest-environment jsdom
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { useWorkspace } from '../../stores/workspace';
import type { Bootstrap, TestProgress } from '../../types/ipc';
import type { ServerProfile, ServerStore } from '../../types/models';
import ProfileTable from './ProfileTable';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

it('replaces TCP and UDP results in the same cell as each test runs', async () => {
  await i18n.changeLanguage('zh-CN');
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(240);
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
  useWorkspace.getState().setData(data);
  function Table() {
    const current = useWorkspace(state => state.data!);
    return <ProfileTable data={current} fitRequest={0} compact />;
  }

  render(<Table />);
  expect(screen.getByRole('columnheader', { name: '延迟' })).toBeDefined();
  expect(screen.queryByRole('columnheader', { name: 'UDP 延迟' })).toBeNull();
  const values = screen.getByTitle('TCP 42 ms').closest<HTMLElement>('[role="cell"]')!;
  expect(values.textContent).toBe('TCP 42 ms');
  expect(screen.getByTitle('UDP 90 ms').textContent).toBe('UDP 90 ms');

  const progress: TestProgress = {
    taskId: 'udp-test', operation: 'udp', kind: 'udp', completed: 0, total: 1, serverId: 'edge',
    latencyMs: null, speedMbps: null, exitIpInfo: null, outcome: 'running', done: false, cancelled: false,
  };
  act(() => useWorkspace.getState().updateTest({ ...progress, targetIds: ['edge'] }));
  expect(values.textContent).toBe('UDP 测试中…');

  act(() => useWorkspace.getState().updateTest({ ...progress, completed: 1, outcome: 'failed', latencyMs: -1 }));
  expect(values.textContent).toBe('UDP 超时');
  expect(useWorkspace.getState().data!.store.servers[0]).toMatchObject({ latencyMs: 42, udpLatencyMs: -1, lastLatencyKind: 'udp' });

  const tcp = { ...progress, taskId: 'tcp-test', operation: 'tcp' as const, kind: 'tcp' as const };
  act(() => useWorkspace.getState().updateTest({ ...tcp, targetIds: ['edge'] }));
  expect(values.textContent).toBe('TCP 测试中…');
  act(() => useWorkspace.getState().updateTest({ ...tcp, done: true, cancelled: true }));
  expect(values.textContent).toBe('UDP 超时');

  const retry = { ...tcp, taskId: 'tcp-retry' };
  act(() => useWorkspace.getState().updateTest({ ...retry, targetIds: ['edge'] }));
  act(() => useWorkspace.getState().updateTest({ ...retry, completed: 1, outcome: 'result', latencyMs: 56 }));
  expect(values.textContent).toBe('TCP 56 ms');
  expect(useWorkspace.getState().data!.store.servers[0]).toMatchObject({ latencyMs: 56, udpLatencyMs: -1, lastLatencyKind: 'tcp' });
  expect(screen.getByTitle('UDP 90 ms')).toBeDefined();
});
