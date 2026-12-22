// @vitest-environment jsdom
import { cleanup, createEvent, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import '../../i18n';
import { desktop } from '../../lib/tauri';
import { useWorkspace } from '../../stores/workspace';
import type { ServerStore } from '../../types/models';
import GroupPillBar from './GroupPillBar';

afterEach(() => {
  cleanup();
  useWorkspace.setState(useWorkspace.getInitialState(), true);
  vi.restoreAllMocks();
});

const baseStore: ServerStore = {
  servers: [],
  subscriptions: [],
  localGroups: [
    { id: 'g1', name: 'Alpha', sort: 'ORIGINAL', balanceNodeIds: [], balanceTestUrl: '', balanceIntervalSeconds: 300 },
    { id: 'g2', name: 'Beta', sort: 'ORIGINAL', balanceNodeIds: [], balanceTestUrl: '', balanceIntervalSeconds: 300 },
    { id: 'g3', name: 'Gamma', sort: 'ORIGINAL', balanceNodeIds: [], balanceTestUrl: '', balanceIntervalSeconds: 300 },
  ],
  groupOrder: ['g1', 'g2', 'g3'],
  localSort: 'ORIGINAL',
};

function makeTransfer(initial: Record<string, string> = {}) {
  const data = new Map<string, string>(Object.entries(initial));
  return {
    effectAllowed: 'all',
    dropEffect: 'none',
    get types() { return [...data.keys()]; },
    setData: (type: string, value: string) => { data.set(type, value); },
    getData: (type: string) => data.get(type) ?? '',
  };
}

function dragEvent(node: Element, kind: 'dragStart' | 'dragOver' | 'drop', dataTransfer: ReturnType<typeof makeTransfer>, clientX = 0) {
  const event = createEvent[kind](node);
  Object.defineProperty(event, 'dataTransfer', { value: dataTransfer });
  Object.defineProperty(event, 'clientX', { value: clientX });
  fireEvent(node, event);
}

it('drags a group onto the right half of the last pill to move it to the end', async () => {
  const reorder = vi.spyOn(desktop, 'reorderGroups').mockImplementation(async ids => ({ ...baseStore, groupOrder: ids }));
  render(<GroupPillBar store={baseStore} />);
  const alpha = screen.getByRole('button', { name: /Alpha/ });
  const gamma = screen.getByRole('button', { name: /Gamma/ });
  vi.spyOn(gamma, 'getBoundingClientRect').mockReturnValue({ left: 200, width: 100, right: 300, top: 0, bottom: 28, height: 28, x: 200, y: 0, toJSON: () => ({}) });

  const dataTransfer = makeTransfer();
  dragEvent(alpha, 'dragStart', dataTransfer, 20);
  dragEvent(gamma, 'dragOver', dataTransfer, 280);
  dragEvent(gamma, 'drop', dataTransfer, 280);

  await waitFor(() => expect(reorder).toHaveBeenCalledWith(['g2', 'g3', 'g1']));
});

it('drags a group onto the left half of the first pill to move it to the start', async () => {
  const reorder = vi.spyOn(desktop, 'reorderGroups').mockImplementation(async ids => ({ ...baseStore, groupOrder: ids }));
  render(<GroupPillBar store={baseStore} />);
  const alpha = screen.getByRole('button', { name: /Alpha/ });
  const gamma = screen.getByRole('button', { name: /Gamma/ });
  vi.spyOn(alpha, 'getBoundingClientRect').mockReturnValue({ left: 0, width: 100, right: 100, top: 0, bottom: 28, height: 28, x: 0, y: 0, toJSON: () => ({}) });

  const dataTransfer = makeTransfer();
  dragEvent(gamma, 'dragStart', dataTransfer, 250);
  dragEvent(alpha, 'dragOver', dataTransfer, 20);
  dragEvent(alpha, 'drop', dataTransfer, 20);

  await waitFor(() => expect(reorder).toHaveBeenCalledWith(['g3', 'g1', 'g2']));
});

it('reorders groups via context menu move left / move right actions', async () => {
  const reorder = vi.spyOn(desktop, 'reorderGroups').mockImplementation(async ids => ({ ...baseStore, groupOrder: ids }));
  render(<GroupPillBar store={baseStore} />);
  const beta = screen.getByRole('button', { name: /Beta/ });

  fireEvent.contextMenu(beta);
  fireEvent.click(await screen.findByRole('menuitem', { name: '左移' }));
  await waitFor(() => expect(reorder).toHaveBeenCalledWith(['g2', 'g1', 'g3']));

  reorder.mockClear();
  fireEvent.contextMenu(beta);
  fireEvent.click(await screen.findByRole('menuitem', { name: '右移' }));
  await waitFor(() => expect(reorder).toHaveBeenCalledWith(['g1', 'g3', 'g2']));
});

it('scrolls the group bar horizontally when using vertical mouse wheel', () => {
  render(<GroupPillBar store={baseStore} />);
  const list = screen.getByRole('group');
  Object.defineProperty(list, 'scrollWidth', { value: 600, configurable: true });
  Object.defineProperty(list, 'clientWidth', { value: 200, configurable: true });
  list.scrollLeft = 0;

  fireEvent.wheel(list, { deltaY: 80, deltaX: 0 });
  expect(list.scrollLeft).toBe(80);
});

it.each([true, false])('handles rapid clicks after a failed selection (second succeeds %s)', async success => {
  useWorkspace.setState({ data: { store: baseStore } as import('../../types/ipc').Bootstrap });
  const select = vi.spyOn(desktop, 'selectGroup').mockRejectedValueOnce('failed');
  if (success) select.mockResolvedValueOnce(undefined);
  else select.mockRejectedValueOnce('failed again');
  render(<GroupPillBar store={baseStore} />);
  fireEvent.click(screen.getByRole('button', { name: /Alpha/ }));
  fireEvent.click(screen.getByRole('button', { name: /Beta/ }));
  await waitFor(() => expect(select).toHaveBeenCalledTimes(2));
  expect(select.mock.calls).toEqual([['g1'], ['g2']]);
  expect(useWorkspace.getState().data?.store.selectedGroupId).toBe(success ? 'g2' : null);
});
