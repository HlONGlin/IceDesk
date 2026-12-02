// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import i18n from '../../i18n';
import { clipboardImport } from '../../lib/workspaceActions';
import { useWorkspace } from '../../stores/workspace';
import type { ImportPreview } from '../../types/ipc';
import type { ServerStore } from '../../types/models';
import ImportConfirmModal from './ImportConfirmModal';

const mocks = vi.hoisted(() => ({ commitImport: vi.fn(), parseImport: vi.fn(), readText: vi.fn() }));
vi.mock('../../lib/tauri', () => ({ desktop: { commitImport: mocks.commitImport, parseImport: mocks.parseImport } }));
vi.mock('@tauri-apps/plugin-clipboard-manager', () => ({ readText: mocks.readText }));

const store: ServerStore = { servers: [], subscriptions: [], localGroups: [], groupOrder: [], localSort: 'ORIGINAL' };
const groupedStore: ServerStore = {
  ...store,
  localGroups: [{ id: 'personal', name: 'Personal', sort: 'ORIGINAL', balanceNodeIds: [], balanceTestUrl: '', balanceIntervalSeconds: 300 }],
  subscriptions: [{ id: 'feed', name: 'Feed', url: 'https://example.test/sub', sort: 'ORIGINAL', updatedAt: 0, uploadBytes: 0, downloadBytes: 0, updateIntervalHours: 0, downloadedConfigBytes: 0 }],
};
const preview: ImportPreview = { token: 'one-time', source: 'clipboard', valid: 1, duplicates: 0, invalid: 0, protocols: { SOCKS: 1 }, canImportRaw: false, subscriptionName: null };

beforeEach(async () => {
  await i18n.changeLanguage('en');
  mocks.commitImport.mockReset().mockResolvedValue(store);
  mocks.parseImport.mockReset().mockResolvedValue(preview);
  mocks.readText.mockReset().mockResolvedValue('socks5://example.test:1080');
  useWorkspace.setState({ group: '', imports: [] });
});
afterEach(cleanup);

async function renderClipboardPreview() {
  await clipboardImport();
  const [pending] = useWorkspace.getState().imports;
  if (!pending) throw new Error('No clipboard import preview was queued');
  render(<ImportConfirmModal preview={pending} store={groupedStore} />);
}

it('requires choosing a destination when pasting from the All view', async () => {
  await renderClipboardPreview();
  const confirm = screen.getByRole<HTMLButtonElement>('button', { name: 'Confirm' });
  expect(confirm.disabled).toBe(true);
  expect(mocks.commitImport).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText('Destination group'), { target: { value: '@local' } });
  expect(confirm.disabled).toBe(false);
  fireEvent.click(confirm);
  await waitFor(() => expect(useWorkspace.getState().imports).toHaveLength(0));
  expect(mocks.commitImport).toHaveBeenCalledExactlyOnceWith({ token: 'one-time', importRaw: false }, undefined);
});

it.each([
  { selectedGroup: 'personal', destination: 'personal' },
  { selectedGroup: 'feed', destination: 'feed' },
  { selectedGroup: 'feed', destination: 'personal' },
])('prefills $selectedGroup when pasting and confirms to $destination', async ({ selectedGroup, destination }) => {
  useWorkspace.setState({ group: selectedGroup });
  mocks.parseImport.mockImplementationOnce(async () => {
    useWorkspace.setState({ group: '' });
    return preview;
  });
  await renderClipboardPreview();
  const picker = screen.getByLabelText<HTMLSelectElement>('Destination group');
  const confirm = screen.getByRole<HTMLButtonElement>('button', { name: 'Confirm' });
  expect(picker.value).toBe(selectedGroup);
  expect(confirm.disabled).toBe(false);
  expect(mocks.commitImport).not.toHaveBeenCalled();
  if (destination !== selectedGroup) fireEvent.change(picker, { target: { value: destination } });
  fireEvent.click(confirm);
  await waitFor(() => expect(useWorkspace.getState().imports).toHaveLength(0));
  expect(mocks.commitImport).toHaveBeenCalledExactlyOnceWith({ token: 'one-time', importRaw: false }, destination);
});

it('keeps pasted subscription URLs in the new subscription flow', async () => {
  useWorkspace.setState({ group: 'personal' });
  mocks.readText.mockResolvedValueOnce('https://example.test/sub');
  mocks.parseImport.mockResolvedValueOnce({ ...preview, subscriptionName: 'Example', valid: 0 });
  await renderClipboardPreview();
  const picker = screen.getByLabelText<HTMLSelectElement>('Destination group');
  const confirm = screen.getByRole<HTMLButtonElement>('button', { name: 'Confirm' });
  expect(picker.value).toBe('');
  expect(confirm.disabled).toBe(true);
  fireEvent.change(picker, { target: { value: 'new' } });
  fireEvent.click(confirm);
  await waitFor(() => expect(useWorkspace.getState().imports).toHaveLength(0));
  expect(mocks.commitImport).toHaveBeenCalledExactlyOnceWith({ token: 'one-time', importRaw: false }, undefined);
});

it('dismisses a preview without writing any nodes', () => {
  useWorkspace.getState().addImport(preview);
  render(<ImportConfirmModal preview={preview} store={store} />);
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(useWorkspace.getState().imports).toHaveLength(0);
  expect(mocks.commitImport).not.toHaveBeenCalled();
});
