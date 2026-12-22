// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import type { Bootstrap } from '../../types/ipc';
import type { LocalGroup, ServerStore, Subscription } from '../../types/models';
import SubscriptionSettingsModal from './SubscriptionSettingsModal';

const mocks = vi.hoisted(() => ({ convertGroup: vi.fn() }));
vi.mock('../../lib/tauri', () => ({ desktop: { convertGroup: mocks.convertGroup } }));

const group: LocalGroup = { id: 'edge', name: 'Edge', sort: 'NAME', balanceNodeIds: [], balanceTestUrl: '', balanceIntervalSeconds: 300 };
const subscription: Subscription = {
  id: group.id, name: group.name, sort: group.sort, url: 'https://example.test/nodes', downloadBytes: 0, uploadBytes: 0,
  downloadedConfigBytes: 0, updatedAt: 0, updateIntervalHours: 24, userAgent: 'IceDesk test',
};
const initialStore: ServerStore = { servers: [], localGroups: [], subscriptions: [], groupOrder: [group.id], localSort: 'ORIGINAL' };

function openGroup(store: ServerStore) {
  const data = { store, appSettings: { testUrl: 'https://example.test/test' }, desktopSettings: { allowInsecureSubscriptions: false } } as unknown as Bootstrap;
  const close = vi.fn();
  render(<SubscriptionSettingsModal data={data} id={group.id} onClose={close} />);
  return { close, type: screen.getByLabelText('Group type'), save: screen.getByRole<HTMLButtonElement>('button', { name: 'Save and apply' }) };
}

beforeEach(async () => {
  await i18n.changeLanguage('en');
  mocks.convertGroup.mockReset().mockResolvedValue(initialStore);
});
afterEach(cleanup);

it('submits a conversion with the original ID only after a valid subscription URL is entered', async () => {
  const { close, save, type } = openGroup({ ...initialStore, localGroups: [group] });
  fireEvent.change(type, { target: { value: 'subscription' } });
  expect(save.disabled).toBe(true);
  const url = screen.getByLabelText('Subscription URL');
  expect(url.getAttribute('type')).toBe('password');
  fireEvent.click(screen.getByLabelText('Show subscription URL'));
  expect(url.getAttribute('type')).toBe('text');
  fireEvent.change(url, { target: { value: 'http://example.test/nodes' } });
  expect(save.disabled).toBe(true);
  fireEvent.change(url, { target: { value: subscription.url } });
  expect(save.disabled).toBe(false);
  expect(mocks.convertGroup).not.toHaveBeenCalled();
  fireEvent.click(save);
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(mocks.convertGroup).toHaveBeenCalledExactlyOnceWith({
    kind: 'subscription', group: expect.objectContaining({ id: group.id, name: group.name, sort: 'NAME', url: subscription.url }),
  });
});

it('prefills the previous subscription and allows converting it back to a local group', async () => {
  const paused = { ...group, pausedSubscription: { subscription, managedNodeIds: [] } };
  const { type } = openGroup({ ...initialStore, localGroups: [paused] });
  fireEvent.change(type, { target: { value: 'subscription' } });
  expect(screen.getByLabelText<HTMLInputElement>('Subscription URL').value).toBe(subscription.url);
  expect(screen.getByLabelText<HTMLInputElement>('User-Agent').value).toBe(subscription.userAgent);
  cleanup();

  const { close, save, type: existingType } = openGroup({ ...initialStore, subscriptions: [subscription] });
  fireEvent.change(existingType, { target: { value: 'local' } });
  expect(screen.queryByLabelText('Subscription URL')).toBeNull();
  fireEvent.click(save);
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(mocks.convertGroup).toHaveBeenCalledExactlyOnceWith({
    kind: 'local', group: expect.objectContaining({ id: group.id, name: group.name, sort: 'NAME' }),
  });
});
